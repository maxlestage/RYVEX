//! The debugger, driven by its commands as a terminal would.

use ryvex_debug::{Debugger, LineMap};
use ryvex_ir::{Block, Value, parse};

const SAMPLE: &str = include_str!("../../ryvex-ir/tests/sample.ry-ir");

fn debugger(text: &str) -> Debugger {
    let m = parse::module(text).unwrap();
    ryvex_ir::verify::module(&m).unwrap();
    let d = Debugger::new(&m, text);
    assert_eq!(d.mismatch, None);
    d
}

/// Runs a command and checks that what it prints holds every piece.
fn expect(d: &mut Debugger, cmd: &str, pieces: &[&str]) -> String {
    let out = d.command(cmd);
    for p in pieces {
        assert!(out.contains(p), "`{cmd}` printed:\n{out}\nwithout {p:?}");
    }
    out
}

/// The line of a value in the sample.
fn line(f: &str, v: u32) -> u32 {
    LineMap::scan(SAMPLE).unwrap().function(f).unwrap().value_line(Value(v)).unwrap()
}

#[test]
fn breakpoints_and_stepping() {
    let mut d = debugger(SAMPLE);
    expect(&mut d, "break @fact b2", &["Breakpoint 1 at @fact b2, line 21"]);
    expect(&mut d, "info breakpoints", &["@fact b2", "breakpoint"]);
    let l = line("fact", 4);
    expect(
        &mut d,
        "run",
        &["Hello, RYVEX\n", "Breakpoint 1, @fact(5) b2", &format!("{l}  v4:i64 = mul v3, v2  => 5 (0x5)")],
    );
    assert_eq!(d.frames()[0], ("fact".into(), Block(2), Some(Value(4))));
    assert_eq!(d.frames()[1], ("main".into(), Block(0), Some(Value(5))));
    expect(&mut d, "backtrace", &["#0   @fact(5) b2", "#1   @main() b0", "call @fact(v4)"]);
    // The values live after v4: v3 is no longer read.
    let live = expect(&mut d, "print", &["v1:i64 = 1 (0x1)", "v2:i64 = 5 (0x5)", "v4:i64 = 5 (0x5)"]);
    assert!(!live.contains("v3"), "{live}");
    expect(&mut d, "next", &["v5:i64 = sub v2, v1  => 4 (0x4)"]);
    // Into the next block: its phis took the values of the edge.
    expect(&mut d, "next", &["@fact(5) b1", "v6:i8 = icmp sgt v2, v1  => 1 (0x1)"]);
    expect(&mut d, "print v2 v3", &["v2:i64 = 4 (0x4)", "v3:i64 = 5 (0x5)"]);
    expect(&mut d, "continue", &["Breakpoint 1, @fact(5) b2", "=> 20 (0x14)"]);
    // An empty line repeats `continue`.
    expect(&mut d, "", &["=> 60 (0x3c)"]);
    expect(&mut d, "delete 1", &[]);
    expect(&mut d, "info breakpoints", &["No breakpoints"]);
    expect(&mut d, "finish", &["Run till exit from @fact", "@main() b0", "Value returned: 120 (0x78)"]);
    expect(&mut d, "continue", &["Program exited with code 244"]);
    expect(&mut d, "continue", &["The program is not being run."]);
}

#[test]
fn step_into_calls_and_out() {
    let mut d = debugger(SAMPLE);
    expect(&mut d, "start", &["@main() b0", "v0:ptr = addr @hello  => 4096 (0x1000)"]);
    expect(&mut d, "step 4", &["Hello, RYVEX\n", "v4:i64 = iconst 5"]);
    expect(&mut d, "step", &["@fact(5) b0", "v0:i64 = param 0  => 5 (0x5)"]);
    expect(&mut d, "up", &["#1  @main() b0", "call @fact(v4)  (in the call)"]);
    expect(&mut d, "finish", &["not meaningful in the outermost frame"]);
    expect(&mut d, "down", &["#0  @fact(5) b0"]);
    expect(&mut d, "finish", &["Value returned: 120 (0x78)", "v5:i64 = call @fact(v4)  => 120 (0x78)"]);
    // A slot, a store that is never traced, and the memory it changed.
    expect(&mut d, "next 2", &["v7:i64 = load v6+8  => 120 (0x78)"]);
    expect(&mut d, "x v6 16", &["78 00 00 00 00 00 00 00", "........x......."]);
    expect(&mut d, "x @hello 13", &["48 65 6c 6c 6f", "Hello, RYVEX."]);
    // An indirect call, through the table.
    expect(&mut d, "next 3", &["v10:i64 = iconst 3"]);
    expect(&mut d, "step", &["@square(3) b0"]);
    expect(&mut d, "bt", &["#1   @main() b0", "call_ind v9(v10)"]);
    expect(&mut d, "until b0", &["@main() b0", "call_ind v9(v10)  => 9 (0x9)"]);
    expect(&mut d, "kill", &["Program killed."]);
    expect(&mut d, "print v1", &["not being run"]);
}

#[test]
fn locations() {
    let mut d = debugger(SAMPLE);
    let l = line("fib", 4);
    expect(&mut d, &format!("break {l}"), &[&format!("@fib b2 v4, line {l}")]);
    expect(&mut d, &format!("break sample.ry-ir:{}", l + 1), &["@fib b2 v5"]);
    // A store has no value: the program stops after the next instruction that has one.
    expect(&mut d, &format!("break {}", line("main", 6) + 1), &["@main b0 v7"]);
    expect(&mut d, "break @fib", &["@fib, line 29"]);
    expect(&mut d, "break @fact v3", &["@fact b1", "the phi v3"]);
    expect(&mut d, "break 20", &["terminator of b1"]);
    expect(&mut d, "break 2", &["in no function"]);
    expect(&mut d, "break @nothing", &["no function @nothing"]);
    expect(&mut d, "break @fib b9", &["has no b9"]);
    expect(&mut d, "delete 9", &["No breakpoint number 9"]);
    expect(&mut d, "delete 5", &[]);
    expect(&mut d, "run", &["Breakpoint 3, @main() b0", "v7:i64 = load v6+8"]);
    expect(&mut d, "continue", &["Breakpoint 4, @fib(10) b0"]);
    expect(&mut d, "continue", &["Breakpoint 1, @fib(10) b2", "v4:i64 = sub v0, v3  => 9 (0x9)"]);
    expect(&mut d, "delete", &["Deleted every breakpoint."]);
    expect(&mut d, "list", &[&format!("=> {l:>4}    v4:i64 = sub v0, v3")]);
    expect(&mut d, "list", &["fn @classify(i32) -> i32 {"]);
    expect(&mut d, "list @square", &["fn @square(i64) -> i64 {"]);
    expect(&mut d, "info values", &["v0:i64 = 10 (0xa)", "v4:i64 = 9 (0x9)"]);
    expect(&mut d, "quit", &[]);
    assert!(d.quit_requested());
}

#[test]
fn watchpoints() {
    let mut d = debugger(SAMPLE);
    expect(&mut d, "watch @fact v3", &["Watchpoint 1: @fact v3"]);
    // v3 is a phi: it changes when b1 is entered, seen at the next stop.
    expect(&mut d, "run", &["Watchpoint 1: @fact v3", "Old value = <not set>", "New value = 1 (0x1)"]);
    expect(&mut d, "continue", &["Old value = 1 (0x1)", "New value = 5 (0x5)"]);
    expect(&mut d, "continue", &["New value = 20 (0x14)"]);
    expect(&mut d, "info breakpoints", &["watchpoint", "@fact v3"]);
}

#[test]
fn arguments_and_entries() {
    let mut d = debugger(SAMPLE);
    expect(&mut d, "run @fact 6", &["Program exited with code 720"]);
    expect(&mut d, "run @classify 7", &["Program exited with code 70"]);
    expect(&mut d, "run @classify -9", &["Program exited with code -9"]);
    expect(&mut d, "run @fact", &["takes 1 arguments"]);
    expect(&mut d, "run @fact x", &["x is not a i64"]);
    expect(&mut d, "break @fib", &[]);
    expect(&mut d, "run @fib 3", &["@fib(3) b0"]);
    expect(&mut d, "run @fib 4", &["Restarting the program.", "@fib(4) b0"]);
    expect(&mut d, "print @table", &["@table = 0x1010"]);
}

const DIV: &str = "\
fn @div(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = sdiv v0, v1
  ret v2
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 10
  v1:i64 = iconst 0
  v2:i64 = call @div(v0, v1)
  v3:i32 = trunc v2
  ret v3
}
";

#[test]
fn errors_leave_the_state() {
    let mut d = debugger(DIV);
    expect(
        &mut d,
        "run",
        &["Program stopped on an error: @div: v2", "@div(10, 0) b0, line 4", "   5  v2:i64 = sdiv v0, v1"],
    );
    expect(&mut d, "bt", &["#0   @div(10, 0)", "#1   @main() b0, line 13"]);
    expect(&mut d, "print v1", &["v1:i64 = 0 (0x0)"]);
    expect(&mut d, "step", &["stopped on an error"]);
    expect(&mut d, "x 16 4", &["Cannot access memory at address 0x10"]);
}

#[test]
fn hidden_code() {
    let text = include_str!("engine.rs");
    let start = text.find("data @msg").unwrap();
    let end = text[start..].find("\"#;").unwrap();
    let program = &text[start..start + end];
    let mut d = debugger(program);
    expect(&mut d, "break @inner", &[]);
    expect(&mut d, "break @leaf", &[]);
    expect(&mut d, "run", &["Breakpoint 1, @inner() b0", "v0:i64 = iconst 7"]);
    expect(&mut d, "bt", &["#1   @outer() b0", "v0:i64 = call @inner()", "#2   @main() b0", "call @outer()"]);
    expect(&mut d, "finish", &["Value returned: 7 (0x7)", "@outer() b0"]);
    expect(&mut d, "continue", &["Breakpoint 2, @leaf(", "v0:ptr = param 0"]);
    expect(&mut d, "bt", &["call_ind v4(v5, v0)"]);
    expect(&mut d, "next 2", &["v6:i64 = load v5+8  => 7 (0x7)"]);
    expect(&mut d, "next 7", &["v13:ptr = call @realloc(v8, v12)"]);
    expect(&mut d, "next 4", &["AAAdefgh\n", "v17:i64 = sys write(v16, v13, v10)  => 10 (0xa)"]);
    expect(&mut d, "x v13 10", &["41 41 41 64 65 66 67 68 0a 00"]);
    expect(&mut d, "continue", &["Program exited with code"]);
}

#[test]
fn text_that_does_not_match() {
    let m = parse::module(SAMPLE).unwrap();
    let mut other = m.clone();
    other.functions[1].blocks[2].insts.swap(0, 1);
    let mut d = Debugger::new(&other, SAMPLE);
    assert!(d.mismatch.as_deref().is_some_and(|e| e.contains("@fact")), "{:?}", d.mismatch);
    expect(&mut d, "break @fact b2", &["@fact b2"]);
    expect(&mut d, "run", &["Breakpoint 1, @fact(5) b2\n", "v5:i64 = sub v2, v1"]);
    expect(&mut d, &format!("break {}", line("fact", 4)), &["does not match"]);
}

#[test]
fn repl_on_a_terminal() {
    let m = parse::module(SAMPLE).unwrap();
    let input = "help\nbreak @square\nrun\nbt\n\nquit\nrun\n";
    let mut out = vec![];
    ryvex_debug::repl(&m, SAMPLE, input.as_bytes(), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("RYVEX debugger: 5 functions"), "{out}");
    assert!(out.contains("(ryvex) Commands:"), "{out}");
    assert!(out.contains("Breakpoint 1, @square(3) b0"), "{out}");
    assert!(out.contains("#1   @main() b0"), "{out}");
    // `quit` ends the session: the last `run` is not read.
    assert_eq!(out.matches("(ryvex) ").count(), 6, "{out}");
}
