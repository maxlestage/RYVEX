//! What the optimizer may do with inline assembly: nothing to a statement
//! that has effects, wherever it is; one whose outputs nobody reads may go
//! if it has none.

mod common;

use ryvex_ir::*;
use ryvex_opt::*;

/// The function `f` of a module after a level.
fn optimized(text: &str, level: Level) -> String {
    let mut m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("the test is broken: {e}\n{text}"));
    optimize(&mut m, level);
    verify::module(&m).unwrap_or_else(|e| panic!("broken: {e}\n{m}"));
    m.functions[0].to_string()
}

fn times(text: &str, what: &str) -> usize {
    text.matches(what).count()
}

#[test]
fn equal_statements_are_not_merged_and_unused_ones_go() {
    // Two reads of a counter are two values, volatile or not; so are two
    // of the same operand.
    let body = |volatile: &str, back: &str| {
        format!(
            "export fn @f(i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = asm {volatile}\"one %0\" [out i64 r, in r v0]\n  \
             v2:i64 = asm {volatile}\"one %0\" [out i64 r, in r v0]\n  v3:i64 = sub v1, v2\n  ret {back}\n}}\n"
        )
    };
    for level in [Level::O1, Level::O2] {
        for volatile in ["", "volatile "] {
            assert_eq!(times(&optimized(&body(volatile, "v3"), level), "\"one %0\""), 2);
        }
        assert_eq!(times(&optimized(&body("", "v1"), level), "\"one %0\""), 1);
        assert_eq!(times(&optimized(&body("", "v0"), level), "\"one %0\""), 0);
        assert_eq!(times(&optimized(&body("volatile ", "v0"), level), "\"one %0\""), 2);
        assert_eq!(times(&optimized(&body("memory ", "v0"), level), "\"one %0\""), 2);
    }
}

/// A statement of vectors and constants alone is a computation: the
/// instructions of the headers of x86 are written so.
#[test]
fn computations_of_vectors_are_values() {
    let text = |place: &str| {
        format!(
            "export fn @f(i32x4, i64) -> i32x4 {{\nb0:\n  v0:i32x4 = param 0\n  v1:i64 = param 1\n  v2:i64 = iconst 0\n  \
             jump b1\nb1:\n  v3:i64 = phi [b0: v2], [b2: v6]\n  v4:i32x4 = phi [b0: v0], [b2: v9]\n  \
             v5:i8 = icmp slt v3, v1\n  br v5, b2, b3\nb2:\n  v7:i32x4 = asm {place}\"one %1, %0\" [out i32x4 x, in x v0]\n  \
             v8:i32x4 = asm {place}\"one %1, %0\" [out i32x4 x, in x v0]\n  v10:i32x4 = vadd v4, v7\n  \
             v9:i32x4 = vadd v10, v8\n  v11:i64 = iconst 1\n  v6:i64 = add v3, v11\n  jump b1\nb3:\n  ret v4\n}}\n"
        )
    };
    let places = |out: &str| -> Vec<bool> {
        let m = parse::function(out).unwrap();
        let cfg = analysis::Cfg::new(&m);
        let loops = analysis::loops(&cfg, &analysis::DomTree::new(&cfg));
        let mut inside = vec![];
        for (b, block) in m.blocks.iter().enumerate() {
            let of = block.insts.iter().filter(|&&v| matches!(m.inst(v), Inst::Asm(_)));
            inside.extend(of.map(|_| loops.iter().any(|l| l.blocks.contains(&Block(b as u32)))));
        }
        inside
    };
    let out = optimized(&text(""), Level::O2);
    assert_eq!(places(&out), [false], "one, before the loop: {out}");
    let out = optimized(&text("volatile "), Level::O2);
    assert!(places(&out).len() >= 2 && places(&out).iter().any(|&x| x), "{out}");
}

/// One the program wrote behind a test in a loop stays behind it: the test
/// may be of the processor. One that may run anywhere leaves the loop.
#[test]
fn computations_behind_a_test() {
    let places = |word: &str| -> usize {
        let text = format!(
            "export fn @f(i32x4, i64, i8) -> i32x4 {{\nb0:\n  v0:i32x4 = param 0\n  v1:i64 = param 1\n  \
             v2:i8 = param 2\n  v3:i64 = iconst 0\n  v4:i64 = iconst 1\n  jump b1\nb1:\n  \
             v5:i64 = phi [b0: v3], [b4: v11]\n  v6:i32x4 = phi [b0: v0], [b4: v10]\n  \
             v7:i8 = icmp slt v5, v1\n  br v7, b2, b5\nb2:\n  br v2, b3, b4\nb3:\n  \
             v8:i32x4 = asm {word}\"one %1, %0\" [out i32x4 x, in x v0]\n  v9:i32x4 = vadd v6, v8\n  jump b4\nb4:\n  \
             v10:i32x4 = phi [b2: v6], [b3: v9]\n  v11:i64 = add v5, v4\n  jump b1\nb5:\n  ret v6\n}}\n"
        );
        let mut m = parse::module(&text).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        ryvex_opt::licm::run(&mut m.functions[0]);
        let f = &m.functions[0];
        let of = |b: &Block| f.block(*b).insts.iter().any(|&v| matches!(f.inst(v), Inst::Asm(_)));
        (0..f.blocks.len() as u32).map(Block).find(of).expect("the statement").index()
    };
    assert_eq!((places(""), places("anywhere ")), (3, 0));
}

/// A function that may use more instructions than its caller stays out of
/// it, even if it must be inlined; the other way it goes.
#[test]
fn extensions_of_the_processor_and_inlining() {
    let calls = |caller: &str, callee: &str, inline: &str| {
        let text = format!(
            "export fn @f(i64) -> i64{caller} {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = call @g(v0)\n  ret v1\n}}\n\
             fn @g(i64) -> i64{inline}{callee} {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = mul v0, v0\n  ret v1\n}}\n"
        );
        times(&optimized(&text, Level::O2), "call @g")
    };
    let (few, more) = (" cpu \"sse3\"", " cpu \"sse3,ssse3,avx\"");
    assert_eq!(calls("", "", ""), 0);
    assert_eq!(calls(few, few, ""), 0);
    assert_eq!(calls(more, few, ""), 0);
    assert_eq!(calls(few, more, ""), 1);
    assert_eq!(calls(" cpu \"baseline\"", few, ""), 1);
    assert_eq!(calls(few, " cpu \"baseline\"", ""), 0);
}

#[test]
fn a_statement_in_a_loop_stays_there() {
    // Its operand is the same at each turn, and nobody reads its output;
    // the loop counts to what it is given, and is not removed either.
    let text = "export fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 0\n  jump b1\nb1:\n  \
                v2:i64 = phi [b0: v1], [b2: v5]\n  v3:i8 = icmp slt v2, v0\n  br v3, b2, b3\nb2:\n  \
                v4:i64 = asm volatile \"turn %0\" [out i64 r, in r v0]\n  v6:i64 = iconst 1\n  \
                v5:i64 = add v2, v6\n  jump b1\nb3:\n  ret v1\n}\n";
    for level in [Level::O1, Level::O2] {
        let out = optimized(text, level);
        let m = parse::function(&out).unwrap();
        let cfg = analysis::Cfg::new(&m);
        let loops = analysis::loops(&cfg, &analysis::DomTree::new(&cfg));
        assert!(times(&out, "\"turn %0\"") >= 1, "{out}");
        for (b, block) in m.blocks.iter().enumerate() {
            if block.insts.iter().any(|&v| matches!(m.inst(v), Inst::Asm(_))) {
                assert!(loops.iter().any(|l| l.blocks.contains(&Block(b as u32))), "out of its loop: {out}");
            }
        }
    }
}

#[test]
fn memory_is_what_a_statement_says() {
    // What a slot holds is not known after a statement that may write it:
    // by its operand, by the clobber once its address is out; it is where
    // the statement says nothing of memory.
    let text = |asm: &str| {
        format!(
            "export fn @f() -> i64 {{\nb0:\n  v0:ptr = slot 8, 8\n  v1:i64 = iconst 77\n  store v1, v0\n  {asm}\n  \
             v3:i64 = load v0\n  ret v3\n}}\n"
        )
    };
    for level in [Level::O1, Level::O2] {
        for (asm, known) in [
            ("asm volatile \"incq %0\" [mem v0]", false),
            ("asm volatile memory \"incq (%0)\" [in r v0]", false),
            ("asm volatile memory \"nop\" []", true),
            ("asm volatile \"nop\" [in r v1]", true),
        ] {
            let out = optimized(&text(asm), level);
            assert_eq!(times(&out, "load"), if known { 0 } else { 1 }, "{asm}: {out}");
            assert_eq!(times(&out, "asm volatile"), 1, "{out}");
            // The value is there when the statement reads it.
            assert!(known || out.find("store").unwrap() < out.find("asm").unwrap(), "{out}");
        }
    }
    // A global is read again after a barrier, and written before it.
    let global = "data mut @g align 8 = zeroes 8\nexport fn @f() -> i64 {\nb0:\n  v0:ptr = addr @g\n  v1:i64 = load v0\n  \
                  v2:i64 = iconst 5\n  store v2, v0\n  asm volatile memory \"\" []\n  v3:i64 = load v0\n  \
                  store v1, v0\n  v4:i64 = add v1, v3\n  ret v4\n}\n";
    let out = optimized(global, Level::O2);
    assert_eq!((times(&out, "load"), times(&out, "store")), (2, 2), "{out}");
}

/// The random programs of the other tests, with an empty statement around
/// some of their values: each does the same at every level.
#[test]
fn random_programs_with_statements_keep_what_they_do() {
    let mut rng = common::Rng::new(41);
    for seed in 0..60 {
        let mut m = common::module(seed);
        for f in &mut m.functions {
            for b in 0..f.blocks.len() {
                let mut at = 0;
                while at < f.blocks[b].insts.len() {
                    let v = f.blocks[b].insts[at];
                    at += 1;
                    let ty = match f.inst(v) {
                        Inst::Bin(..) | Inst::Load(..) | Inst::Iconst(_) => f.value_type(v),
                        _ => continue,
                    };
                    if rng.below(4) != 0 {
                        continue;
                    }
                    // `v` is now the statement, tied to the value it was.
                    let was = f.inst(v).clone();
                    let moved = f.add_inst(was, Some(ty));
                    f.set_tag(moved, f.tag(v));
                    let place = AsmPlace::Class(AsmClass::Int);
                    let asm = Asm {
                        template: String::new(),
                        intel: false,
                        volatile: rng.below(2) == 0,
                        memory: rng.below(2) == 0,
                        anywhere: false,
                        operands: vec![
                            AsmOperand::Out { ty, place, early: false },
                            AsmOperand::Tied { value: moved, to: 0 },
                        ],
                        clobbers: vec![],
                    };
                    *f.inst_mut(v) = Inst::Asm(Box::new(asm));
                    f.blocks[b].insts.insert(at - 1, moved);
                    at += 1;
                }
            }
        }
        verify::module(&m).unwrap_or_else(|e| panic!("the test is broken: {e}\n{m}"));
        // Some of these programs stop, which is not what is looked at here.
        let Ok(before) = common::run(&m) else { continue };
        for level in [Level::O1, Level::O2] {
            let mut after = m.clone();
            optimize(&mut after, level);
            common::assert_same(&before, &common::run(&after), &format!("seed {seed}, {level:?}"), &after);
        }
    }
}

/// A hint of a front end that memory is wanted soon stays, but does not
/// stop what the other statements stop: what was read or stored before it
/// is known after it.
#[test]
fn a_hint_stops_nothing() {
    let text = |asm: &str| {
        format!(
            "export fn @f(ptr) -> i64 {{\nb0:\n  v0:ptr = param 0\n  v1:i64 = load v0+0\n  {asm} [mem v0+8]\n  \
             v2:i64 = load v0+0\n  v3:i64 = sub v1, v2\n  ret v3\n}}\n"
        )
    };
    for hint in ["asm volatile anywhere \"prefetcht0 %0\"", "asm volatile anywhere \"prfm pldl1keep, %0\""] {
        let f = optimized(&text(hint), Level::O2);
        assert_eq!((times(&f, "asm volatile anywhere"), times(&f, "load")), (1, 0), "{f}");
    }
    // One the program wrote, or one that does more, stops them.
    for other in ["asm volatile \"prefetcht0 %0\"", "asm volatile anywhere \"clflush %0\""] {
        let f = optimized(&text(other), Level::O2);
        assert_eq!(times(&f, "load"), 2, "{f}");
    }
}
