//! The passes on functions with calls that may unwind: the result is well
//! formed (the verifier knows what a landing block may read), the calls keep
//! their landing blocks, and what runs without an exception runs the same.

use ryvex_ir::*;
use ryvex_opt::*;

const FUEL: u64 = 1_000_000;

fn parsed(text: &str) -> Module {
    let m = parse::module(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&m).unwrap_or_else(|e| panic!("the test is broken: {e}\n{m}"));
    m
}

/// Checks that `after` is well formed and runs `main` as `before` does.
fn check_same(before: &Module, after: &Module) {
    verify::module(after).unwrap_or_else(|e| panic!("broken: {e}\n{after}"));
    if before.function("main").is_some() {
        let a = interp::run(before, "main", &[], FUEL).expect("the original runs");
        let b = interp::run(after, "main", &[], FUEL).unwrap_or_else(|e| panic!("{e}\n{after}"));
        assert_eq!((a.code, a.stdout), (b.code, b.stdout), "different behavior\n{after}");
    }
}

fn apply(text: &str, pass: fn(&mut Function) -> bool) -> Module {
    let before = parsed(text);
    let mut after = before.clone();
    for f in &mut after.functions {
        pass(f);
    }
    check_same(&before, &after);
    after
}

fn count(f: &Function, pred: impl Fn(&Inst) -> bool) -> usize {
    f.blocks.iter().flat_map(|b| &b.insts).filter(|&&v| pred(f.inst(v))).count()
}

fn invokes(f: &Function) -> usize {
    f.blocks.iter().filter(|b| matches!(b.term, Term::Invoke(..))).count()
}

/// A function with every construct (another module may put its own @twice in
/// the place of this one, which may then unwind): two calls that may unwind, one with a
/// result, a landing block that compares the selector, a cleanup that
/// resumes, slots written before the calls and read in the landing blocks.
const GUARDED: &str = "weak fn @twice(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = add v0, v0
  ret v1
}
export fn @guarded(i64) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 8, 8
  v2:ptr = slot 8, 8
  v3:i64 = iconst 5
  store v3, v1
  store v0, v2
  v4:i64 = call @twice(v0)
  invoke b1, b2
b1:
  v5:i64 = add v4, v3
  store v5, v1
  v6:i64 = call @twice(v5)
  invoke b3, b4
b2:
  v7:ptr = landingpad catch @_ZTIi, catch null
  v8:i32 = result v7, 1
  v9:i32 = typeid @_ZTIi
  v10:i8 = icmp eq v8, v9
  v11:i64 = load v1
  br v10, b5, b6
b3:
  v12:i64 = load v1
  v13:i64 = add v6, v12
  ret v13
b4:
  v14:ptr = landingpad cleanup
  v15:i64 = load v1
  v16:i64 = load v2
  v17:i64 = add v15, v16
  call @note(v17)
  resume v14
b5:
  ret v11
b6:
  v18:i64 = load v2
  ret v18
}
fn @note(i64) {
b0:
  ret
}
export fn @main() -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = iconst 3
  v1:i64 = call @guarded(v0)
  ret v1
}";

/// The landing blocks of @guarded, as the passes must leave them.
fn check_guarded(m: &Module) {
    let f = m.function("guarded").unwrap();
    assert_eq!(f.personality.as_deref(), Some("__gxx_personality_v0"));
    let pads: Vec<&Inst> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .map(|&v| f.inst(v))
        .filter(|i| matches!(i, Inst::LandingPad { .. }))
        .collect();
    let catch =
        Inst::LandingPad { cleanup: false, clauses: vec![Clause::Catch(Some("_ZTIi".into())), Clause::Catch(None)] };
    assert!(pads.contains(&&catch), "{f}");
    assert!(pads.contains(&&Inst::LandingPad { cleanup: true, clauses: vec![] }), "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::TypeId(_))), 1, "{f}");
    assert_eq!(f.blocks.iter().filter(|b| matches!(b.term, Term::Resume(_))).count(), 1, "{f}");
    assert_eq!(invokes(f), 2, "{f}");
    for (i, b) in f.blocks.iter().enumerate() {
        if let Term::Invoke(_, landing) = b.term {
            assert!(f.invoke_call(Block(i as u32)).is_some(), "{f}");
            assert!(f.is_landing(landing), "{f}");
        }
    }
}

#[test]
fn every_pass_keeps_the_landing_blocks() {
    let passes: [ryvex_opt::Pass; 17] = [
        ("simplify_cfg", simplify_cfg::run),
        ("fold", fold::run),
        ("sccp", sccp::run),
        ("dce", dce::run),
        ("mem2reg", mem2reg::run),
        ("sroa", sroa::run),
        ("gvn", gvn::run),
        ("gvn for big-endian targets", gvn::run_big),
        ("licm", licm::run),
        ("unroll", unroll::run),
        ("rotate", rotate::run),
        ("lsr", lsr::run),
        ("thread_jumps", thread_jumps::run),
        ("addresses", addresses::run),
        ("sink", sink::run),
        ("memops", memops::run),
        ("compact", compact::run),
    ];
    for (name, pass) in passes {
        eprintln!("{name}");
        let m = apply(GUARDED, pass);
        check_guarded(&m);
        // Twice, and after every other pass.
        let mut again = m.clone();
        for (_, other) in passes {
            for f in &mut again.functions {
                other(f);
                pass(f);
            }
            verify::module(&again).unwrap_or_else(|e| panic!("{name}: {e}\n{again}"));
        }
        check_same(&m, &again);
        check_guarded(&again);
    }
}

#[test]
fn the_optimizer_keeps_the_landing_blocks() {
    let before = parsed(GUARDED);
    for level in [Level::O1, Level::O2] {
        let mut after = before.clone();
        optimize(&mut after, level);
        check_same(&before, &after);
        check_guarded(&after);
        // Where @twice is what it is, no exception leaves it.
        let mut known = parsed(&GUARDED.replace("weak ", ""));
        optimize(&mut known, level);
        check_same(&before, &known);
        assert_eq!(invokes(known.function("guarded").unwrap()), 0, "{known}");
        assert_eq!(interp::run(&after, "main", &[], FUEL).unwrap().code, (3 * 2 + 5) * 2 + (3 * 2 + 5));
    }
}

/// A slot read in a landing block that two calls unwind to, with another
/// value before each: the value needs a phi, and an unwinding edge copies
/// nothing. Each call gets a landing block of its own, which jumps to what
/// was the common one, with the phi; a slot written once needs none.
#[test]
fn mem2reg_gives_each_call_a_landing_block_where_a_slot_needs_a_phi() {
    let m = apply(
        "export fn @main() -> i64 personality @p {
b0:
  v0:ptr = slot 8, 8
  v1:ptr = slot 8, 8
  v2:i64 = iconst 1
  v3:i64 = iconst 2
  store v2, v0
  store v3, v1
  call @first()
  invoke b1, b3
b1:
  store v3, v0
  call @first()
  invoke b2, b3
b2:
  v6:i64 = load v0
  v7:i64 = load v1
  v8:i64 = add v6, v7
  ret v8
b3:
  v9:ptr = landingpad catch null
  v10:i64 = load v0
  v11:i64 = load v1
  v12:i64 = add v10, v11
  ret v12
}
fn @first() {
b0:
  ret
}",
        mem2reg::run,
    );
    let f = m.function("main").unwrap();
    assert_eq!(count(f, |i| matches!(i, Inst::Slot { .. } | Inst::Load(..) | Inst::Store(..))), 0, "{f}");
    let of = |f: &Function| {
        let pads: Vec<Block> =
            f.block_ids().filter(|&b| f.is_landing(b)).inspect(|&b| assert!(f.block(b).insts.len() <= 2)).collect();
        let to: Vec<Vec<Block>> = pads.iter().map(|&b| f.block(b).term.successors()).collect();
        (pads.len(), to)
    };
    let (pads, to) = of(f);
    assert_eq!((pads, &to[0]), (2, &to[1]), "{f}");
    // (The exception itself is read by nothing.)
    let value = |i: &Inst| matches!(i, Inst::Phi(incoming) if !incoming.iter().any(|e| matches!(f.inst(e.1), Inst::LandingPad { .. })));
    assert_eq!(count(f, value), 1, "{f}");
    // They stay apart: they give the phi other values. With the same ones,
    // they are put together again.
    let mut again = f.clone();
    assert!(!landings::run(&mut again), "{again}");
    let same = apply(&m.to_string().replacen("iconst 2", "iconst 1", 1), |f| gvn::run(f) | landings::run(f));
    let f = same.function("main").unwrap();
    assert_eq!((of(f).0, invokes(f)), (1, 2), "{f}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 4);
}

/// A block two ways go to, one of which decides its branch, and a loop with a
/// second way out: with the copy of the block, or of the head of the loop, a
/// value read in a landing block that two calls unwind to would need a phi
/// there. Both stay as they are; where one call alone unwinds, the block is
/// gone through.
#[test]
fn no_copy_of_a_block_needs_a_phi_in_a_landing_block() {
    let through = |second: &str| {
        format!(
            "export fn @f(i64) -> i64 personality @p {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = and v0, v1
  v3:i64 = iconst 0
  br v2, b1, b2
b1:
  v4:i64 = mul v0, v0
  jump b3
b2:
  jump b3
b3:
  v5:i64 = phi [b1: v4], [b2: v3]
  v6:i64 = add v5, v0
  br v5, b4, b5
b4:
  call @g(v5)
  invoke b5, b6
b5:
  call @g(v0)
  {second}
b6:
  v9:ptr = landingpad catch null
  ret v6
b7:
  ret v1
b8:
  v11:ptr = landingpad catch null
  ret v3
}}
fn @g(i64) {{
b0:
  v0:i64 = param 0
  ret
}}"
        )
    };
    let run = |text: &str, pass: fn(&mut Function) -> bool| {
        let mut m = parsed(text);
        let changed = pass(&mut m.functions[0]);
        verify::module(&m).unwrap_or_else(|e| panic!("broken: {e}\n{m}"));
        changed
    };
    assert!(!run(&through("invoke b7, b6"), thread_jumps::run));
    assert!(run(&through("invoke b7, b8"), thread_jumps::run));
    let turned = |landing: &str| {
        format!(
            "export fn @f(i64) -> i64 personality @p {{
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  jump b1
b1:
  v2:i64 = phi [b0: v0], [b8: v4]
  v3:i64 = and v2, v0
  br v3, b2, b4
b2:
  v4:i64 = sub v2, v1
  br v4, b3, b4
b3:
  call @g(v4)
  invoke b8, b5
b4:
  call @g(v3)
  invoke b7, {landing}
b5:
  v7:ptr = landingpad catch null
  ret v2
b6:
  v8:ptr = landingpad catch null
  ret v0
b7:
  ret v2
b8:
  jump b1
}}
fn @g(i64) {{
b0:
  v0:i64 = param 0
  ret
}}"
        )
    };
    assert!(!run(&turned("b5"), rotate::run));
    assert!(run(&turned("b6"), rotate::run));
}

const CALLEES: &str = "fn @small(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 1
  v2:i64 = add v0, v1
  ret v2
}
fn @catcher(i64) -> i64 personality @__gxx_personality_v0 {
b0:
  v0:i64 = param 0
  v1:i64 = call @small(v0)
  invoke b1, b2
b1:
  ret v1
b2:
  v2:ptr = landingpad catch null
  v3:i64 = iconst 0
  ret v3
}
";

/// The call of an invoke is inlined like another one; a function with landing
/// pads is, and gives its caller its personality.
#[test]
fn inline_and_calls_that_may_unwind() {
    let text = format!(
        "{CALLEES}export fn @main() -> i64 {{
b0:
  v0:i64 = iconst 40
  v1:i64 = call @catcher(v0)
  v2:i64 = call @small(v1)
  ret v2
}}"
    );
    let before = parsed(&text);
    let mut after = before.clone();
    inline::run(&mut after);
    check_same(&before, &after);
    let f = after.function("main").unwrap();
    // @small unwinds nowhere: nothing is left of the landing block.
    assert_eq!((invokes(f), count(f, |i| matches!(i, Inst::Call(..)))), (0, 0), "{f}");
    let g = after.function("catcher").unwrap();
    assert_eq!((invokes(g), count(g, |i| matches!(i, Inst::Call(..)))), (0, 0), "{g}");
    assert_eq!(interp::run(&after, "main", &[], FUEL).unwrap().code, 42);
    // A call it makes that may unwind goes where that of the invoke went.
    let text = text.replace("  v2:i64 = add v0, v1\n", "  v2:i64 = call @other(v0)\n")
        + "\nweak fn @other(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 1\n  v2:i64 = add v0, v1\n  ret v2\n}";
    let before = parsed(&text);
    let mut after = before.clone();
    inline::run(&mut after);
    check_same(&before, &after);
    let f = after.function("main").unwrap();
    assert_eq!(f.personality.as_deref(), Some("__gxx_personality_v0"), "{f}");
    // (The second call of @small is a plain one.)
    assert_eq!((invokes(f), count(f, |i| matches!(i, Inst::LandingPad { .. }))), (1, 1), "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Call(n, ..) if n == "other")), 2, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 2, "{f}");
}

/// What the backends make of a volatile access or of an atomic operation is
/// no call: inlined under an invoke, it does not become one.
#[test]
fn inline_leaves_the_accesses_of_backends_plain() {
    let of = |access: &str| CALLEES.replace("  v2:i64 = add v0, v1\n", &format!("  v2:i64 = {access}\n"));
    let (volatile, atomic) = (of("call @volatile.load.i64(v3)"), of("call @__ryvex_atomic_add_8(v3, v0)"));
    for text in [volatile, atomic, of("call @other(v3)")] {
        let text = text.replacen("  v1:i64 = iconst 1\n", "  v3:ptr = bitcast v0\n", 1);
        let mut m = parsed(&text);
        inline::run(&mut m);
        verify::module(&m).unwrap();
        let f = m.function("catcher").unwrap();
        assert_eq!(count(f, |i| matches!(i, Inst::Call(..))), 1, "{f}");
        assert_eq!(invokes(f), usize::from(text.contains("@other")), "{f}");
    }
}

/// A caller with another personality could not read the clauses of the
/// callee: the call stays.
#[test]
fn inline_keeps_the_personalities_apart() {
    let text = format!(
        "{CALLEES}export fn @main() -> i64 personality @rust_eh_personality {{
b0:
  v0:i64 = iconst 41
  v1:i64 = call @catcher(v0)
  invoke b1, b2
b1:
  v2:i64 = call @catcher(v1)
  ret v1
b2:
  v3:ptr = landingpad cleanup
  resume v3
}}"
    );
    let before = parsed(&text);
    let mut after = before.clone();
    inline::run(&mut after);
    check_same(&before, &after);
    let f = after.function("main").unwrap();
    assert_eq!(f.personality.as_deref(), Some("rust_eh_personality"));
    assert_eq!(count(f, |i| matches!(i, Inst::Call(n, ..) if n == "catcher")), 2, "{f}");
}

/// A branch the passes fold away takes its call and the landing block of
/// the call with it; the forwarding block after another call is skipped,
/// and the phi that reads the result of the call stays right.
#[test]
fn simplify_cfg_on_the_edges_of_an_invoke() {
    let m = apply(
        "export fn @main() -> i64 personality @p {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 9
  br v0, b1, b2
b1:
  call @never()
  invoke b2, b5
b2:
  v2:i64 = call @nine(v1)
  invoke b3, b6
b3:
  jump b4
b4:
  v3:i64 = phi [b3: v2]
  ret v3
b5:
  v4:ptr = landingpad cleanup
  resume v4
b6:
  v5:ptr = landingpad catch null
  ret v1
}
fn @never() {
b0:
  ret
}
fn @nine(i64) -> i64 {
b0:
  v0:i64 = param 0
  ret v0
}",
        simplify_cfg::run,
    );
    let f = m.function("main").unwrap();
    assert_eq!(invokes(f), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::LandingPad { .. })), 1, "{f}");
    assert_eq!(count(f, |i| matches!(i, Inst::Call(n, ..) if n == "never")), 0, "{f}");
    assert_eq!(f.blocks.iter().filter(|b| matches!(b.term, Term::Resume(_))).count(), 0, "{f}");
    assert_eq!(interp::run(&m, "main", &[], FUEL).unwrap().code, 9);
}

/// A loop whose calls may unwind: to a landing block outside, and to one
/// that goes on with the loop.
#[test]
fn loops_with_calls_that_may_unwind() {
    let text = "export fn @main() -> i64 personality @p {
b0:
  v0:i64 = iconst 0
  v1:i64 = iconst 1
  v2:i64 = iconst 4
  v3:ptr = slot 8, 8
  store v0, v3
  jump b1
b1:
  v4:i64 = phi [b0: v0], [b3: v8], [b5: v12]
  v5:i64 = mul v2, v2
  v6:i64 = call @step(v4)
  invoke b2, b4
b2:
  v7:i64 = add v6, v5
  store v7, v3
  call @check(v7)
  invoke b3, b5
b3:
  v8:i64 = add v4, v1
  v9:i8 = icmp slt v8, v2
  br v9, b1, b6
b4:
  v10:ptr = landingpad cleanup
  resume v10
b5:
  v11:ptr = landingpad catch null
  v12:i64 = add v4, v2
  v13:i8 = icmp slt v12, v5
  br v13, b1, b6
b6:
  v14:i64 = load v3
  ret v14
}
weak fn @step(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = mul v0, v0
  ret v1
}
weak fn @check(i64) {
b0:
  ret
}";
    let before = parsed(text);
    for pass in [licm::run, unroll::run, gvn::run, sccp::run, mem2reg::run, simplify_cfg::run] {
        let mut after = before.clone();
        for f in &mut after.functions {
            pass(f);
        }
        check_same(&before, &after);
        assert_eq!(invokes(after.function("main").unwrap()), 2);
    }
    for level in [Level::O1, Level::O2] {
        let mut after = before.clone();
        optimize(&mut after, level);
        check_same(&before, &after);
        let f = after.function("main").unwrap();
        assert_eq!(invokes(f), 2, "{f}");
        assert_eq!(count(f, |i| matches!(i, Inst::LandingPad { .. })), 2, "{f}");
        assert_eq!(interp::run(&after, "main", &[], FUEL).unwrap().code, 9 + 16);
    }
}

/// A function with a catch and a cleanup of the exceptions of Microsoft, as
/// functions that read and write its record.
const FUNCLETS: &str = "export fn @f(i32) -> i32 personality @__CxxFrameHandler3 funclets [state none, state 0 cleanup @f.cleanup, state none, try 0 to 1 until 2, catch 64 null funclet @f.catch] noinline {
b0:
  v0:i32 = param 0
  v1:ptr = slot 32, 16
  call @__ryvex_funclet_frame(v1)
  store v0, v1+16
  store v0, v1+20
  call @may_throw(v0)
  invoke b1, b2
b1:
  v7:i32 = load v1+16
  v8:i32 = load v1+20
  v9:i32 = add v7, v8
  ret v9
b2:
  v11:ptr = landingpad state 1
  v12:i32 = load v1+16
  v13:i32 = load v1+20
  v14:i32 = add v12, v13
  ret v14
}
fn @f.cleanup(ptr) personality @__CxxFrameHandler3 funclet cleanup of @f noinline {
b0:
  v0:ptr = param 0
  v1:i32 = load v0+16
  v2:i32 = iconst 5
  v3:i32 = add v1, v2
  store v3, v0+16
  ret
}
fn @f.catch(ptr) personality @__CxxFrameHandler3 funclet catch of @f in @f noinline {
b0:
  v0:ptr = param 0
  v1:i64 = iconst 0
  store v1, v0
  ret
}
export fn @main() -> i32 {
b0:
  v0:i32 = iconst 3
  v1:i32 = call @f(v0)
  ret v1
}
";

/// What a funclet reads is written before the call, what it writes is read
/// after it; the funclets are kept while their function is, and nothing of
/// them goes into another one.
#[test]
fn funclets_stay_functions_that_share_a_record() {
    for text in [FUNCLETS.to_string(), FUNCLETS.replacen("] noinline {", "] {", 1)] {
        let before = parsed(&text);
        let mut after = before.clone();
        optimize(&mut after, Level::O2);
        verify::module(&after).unwrap_or_else(|e| panic!("{e}\n{after}"));
        let f = after.function("f").unwrap_or_else(|| panic!("inlined\n{after}"));
        assert!(after.function("f.cleanup").is_some() && after.function("f.catch").is_some(), "{after}");
        assert_eq!((f.funclets.clone(), invokes(f)), (before.function("f").unwrap().funclets.clone(), 1));
        let record = f.funclet_record().unwrap();
        let of_record = |i: &Inst| matches!(i, Inst::Load(base, _) if *base == record);
        assert_eq!((count(f, of_record), count(f, |i| matches!(i, Inst::Store(..)))), (2, 2), "{after}");
        let cleanup = after.function("f.cleanup").unwrap();
        assert_eq!(count(cleanup, |i| matches!(i, Inst::Store(..))), 1, "{after}");
        assert_eq!(count(after.function("main").unwrap(), |i| matches!(i, Inst::Call(..))), 1, "{after}");
    }
    // Nothing calls it: all of it goes.
    let mut unused = parsed(&FUNCLETS.replacen("export fn @f(", "fn @f(", 1).replace("call @f(v0)", "copy v0"));
    optimize(&mut unused, Level::O2);
    assert_eq!(unused.functions.len(), 1, "{unused}");
}
