//! The debugging information of a module (`ryvex_llvm::parse_debug`): the
//! marks it puts in the functions, what they mean, the code that stays the
//! same, and metadata that is damaged, cyclic or very deep, which never
//! refuses a module nor stops the import. What a debugger shows is tested by
//! `ir_debug.rs` of `ryvex-cli`.

use ryvex_ir::{DebugValue, Inst, Module, debug_var_parts, verify};
use ryvex_llvm::debug::{Holds, Numbered};
use ryvex_llvm::{Arch, Imported, Os, Target};
use ryvex_opt::{Level, Pipeline};

/// `work` has a parameter and a variable of a block in slots, one of `twice`
/// that LLVM inlined, a value computed from another, and a loop.
const HAND: &str = r#"
source_filename = "hand.c"
target triple = "x86_64-unknown-linux-gnu"
@total = global i32 40, !dbg !30
define i32 @seen(i32 %x) !dbg !4 {
  store volatile i32 %x, ptr @total, !dbg !5
  ret i32 %x, !dbg !5
}
define i32 @work(i32 %n) !dbg !10 {
entry:
  %n.addr = alloca i32
  %i = alloca i32
  store i32 %n, ptr %n.addr
    #dbg_declare(ptr %n.addr, !13, !DIExpression(), !14)
    #dbg_declare(ptr %i, !17, !DIExpression(), !18)
  store i32 0, ptr %i, !dbg !18
  br label %loop, !dbg !18
loop:
  %a = load i32, ptr %i, !dbg !19
  %b = load i32, ptr %n.addr, !dbg !19
    #dbg_value(i32 %a, !21, !DIExpression(), !22)
  %d = shl i32 %a, 1, !dbg !23
    #dbg_value(i32 %d, !24, !DIExpression(DW_OP_plus_uconst, 1, DW_OP_stack_value), !22)
  %s = call i32 @seen(i32 %d), !dbg !25
  %next = add i32 %a, 1, !dbg !19
  store i32 %next, ptr %i, !dbg !19
  %more = icmp slt i32 %next, %b, !dbg !19
  br i1 %more, label %loop, label %done, !dbg !19
done:
  %r = load i32, ptr %n.addr, !dbg !15
  ret i32 %r, !dbg !15
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "hand", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, globals: !31)
!1 = !DIFile(filename: "hand.c", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !7)
!4 = distinct !DISubprogram(name: "seen", scope: !1, file: !1, line: 1, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 1, column: 20, scope: !4)
!6 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!7 = !{!6, !6}
!10 = distinct !DISubprogram(name: "work", scope: !1, file: !1, line: 10, type: !3, unit: !0, spFlags: DISPFlagDefinition, retainedNodes: !20)
!13 = !DILocalVariable(name: "n", arg: 1, scope: !10, file: !1, line: 10, type: !6)
!14 = !DILocation(line: 10, column: 14, scope: !10)
!15 = !DILocation(line: 15, column: 3, scope: !10)
!16 = distinct !DILexicalBlock(scope: !10, file: !1, line: 11, column: 3)
!17 = !DILocalVariable(name: "i", scope: !16, file: !1, line: 11, type: !6)
!18 = !DILocation(line: 11, column: 12, scope: !16)
!19 = !DILocation(line: 12, column: 8, scope: !16)
!20 = !{!13, !17}
!21 = !DILocalVariable(name: "v", arg: 1, scope: !27, file: !1, line: 4, type: !6)
!22 = !DILocation(line: 0, scope: !27, inlinedAt: !26)
!23 = !DILocation(line: 5, column: 3, scope: !27, inlinedAt: !26)
!24 = !DILocalVariable(name: "w", scope: !27, file: !1, line: 5, type: !6)
!25 = !DILocation(line: 6, column: 3, scope: !27, inlinedAt: !26)
!26 = distinct !DILocation(line: 13, column: 8, scope: !16)
!27 = distinct !DISubprogram(name: "twice", scope: !1, file: !1, line: 4, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!30 = !DIGlobalVariableExpression(var: !32, expr: !DIExpression())
!31 = !{!30}
!32 = distinct !DIGlobalVariable(name: "total", scope: !0, file: !1, line: 2, type: !6, isLocal: false, isDefinition: true)
"#;

const TARGET: Target = Target::new(Arch::X86_64, Os::Linux);

fn import(text: &str, exact: bool) -> Imported {
    let module = ryvex_llvm::parse_debug(text, exact).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let imported = ryvex_llvm::translate_for(&module, TARGET).unwrap_or_else(|e| panic!("{e}\n{text}"));
    verify::module(&imported.module).unwrap_or_else(|e| panic!("{e}\n{}", imported.module));
    imported
}

/// The module without the marks.
fn bare(module: &Module) -> String {
    let mut module = module.clone();
    for f in module.functions.iter_mut().filter(|f| !f.blocks.is_empty()) {
        *f = f.without_debug().0;
    }
    module.to_string()
}

/// The module, imported as if it had no debugging information.
fn plain(text: &str) -> Module {
    ryvex_llvm::import_for(text, TARGET).unwrap().module
}

/// The line of the code of `f` before each instruction that is no mark,
/// without the optimizer.
fn lines(imported: &Imported, name: &str) -> Vec<(String, u32)> {
    let info = imported.debug.as_ref().unwrap();
    let f = imported.module.functions.iter().find(|f| f.name == name).unwrap();
    let mut out = vec![];
    for b in &f.blocks {
        let mut line = 0;
        for &v in &b.insts {
            match f.inst(v) {
                Inst::Debug(var, DebugValue::Line(n, 0)) if debug_var_parts(*var).0 == 0 => {
                    line = info.places[*n as usize].line;
                }
                Inst::Debug(..) => {}
                Inst::Call(callee, ..) => out.push((format!("call {callee}"), line)),
                Inst::Bin(op, ..) => out.push((format!("{op:?}"), line)),
                _ => {}
            }
        }
    }
    out
}

#[test]
fn each_instruction_has_its_place() {
    let imported = import(HAND, true);
    let lines = lines(&imported, "work");
    let of = |what: &str| lines.iter().find(|l| l.0.contains(what)).unwrap_or_else(|| panic!("{what}: {lines:?}")).1;
    assert_eq!((of("Shl"), of("seen"), of("Add")), (5, 6, 12));
}

#[test]
fn the_marks_say_what_the_records_say() {
    for exact in [true, false] {
        let imported = import(HAND, exact);
        let info = imported.debug.as_ref().unwrap();
        let f = imported.module.functions.iter().find(|f| f.name == "work").unwrap();
        let name = |body: usize, n: u32| match &info.bodies[body].numbered[n as usize] {
            Numbered::Variable(v) => (info.metadata.node(v.node).unwrap().text("name").unwrap(), v.holds, v.ops.len()),
            Numbered::Block(b) => (format!("line {}", info.metadata.node(*b).unwrap().number("line")), Holds::Slot, 0),
        };
        let mut seen = vec![];
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Debug(var, what @ (DebugValue::Addr(_) | DebugValue::Value(_))) = f.inst(v) {
                let (scope, n) = debug_var_parts(*var);
                let of = if scope == 0 { "work" } else { &f.inlined[scope as usize - 1].callee };
                seen.push((name(info.functions[of], n), matches!(what, DebugValue::Addr(_))));
            }
        }
        for expected in [
            (("n".to_string(), Holds::Address, 0), true),
            (("i".to_string(), Holds::Address, 0), true),
            (("v".to_string(), Holds::Value, 0), false),
            (("w".to_string(), Holds::Value, 2), false),
        ] {
            let same = |s: &((String, Holds, usize), bool)| s.0.0 == expected.0.0 && s.1 == expected.1;
            let found = seen.iter().find(|s| same(s)).unwrap_or_else(|| panic!("{expected:?} in {seen:?}"));
            // An address that is that of a slot is the slot.
            assert!(found.1 || found.0 == expected.0, "{expected:?}, {found:?}");
            assert_eq!(found.0.2, expected.0.2, "{expected:?}, {found:?}");
        }
        assert_eq!(f.inlined.len(), 1);
        assert_eq!((f.inlined[0].parent, f.inlined[0].line, f.inlined[0].column), (0, 13, 8));
        assert_eq!(info.globals.len(), 1);
    }
}

/// `llvm.dbg.declare` and `llvm.dbg.value` as calls, as LLVM wrote them
/// before version 19, and as records.
#[test]
fn the_calls_of_intrinsics_are_records() {
    let mut calls = String::new();
    for line in HAND.lines() {
        let Some(rest) = line.trim().strip_prefix("#dbg_") else {
            calls += &format!("{line}\n");
            continue;
        };
        let (kind, args) = rest.split_once('(').unwrap();
        let args = args.strip_suffix(')').unwrap();
        let (args, place) = args.rsplit_once(", ").unwrap();
        let mut parts = args.splitn(3, ", ");
        let (value, var, expr) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
        calls +=
            &format!("  call void @llvm.dbg.{kind}(metadata {value}, metadata {var}, metadata {expr}), !dbg {place}\n");
    }
    calls = calls.replace(
        "!llvm.dbg.cu",
        "declare void @llvm.dbg.declare(metadata, metadata, metadata)\n\
         declare void @llvm.dbg.value(metadata, metadata, metadata)\n!llvm.dbg.cu",
    );
    for exact in [true, false] {
        // The name of a function inlined is that of its place in the file.
        let text = |ir: &str| import(ir, exact).module.to_string();
        let (records, calls) = (text(HAND), text(&calls));
        let named = |t: &str| t.lines().filter(|l| !l.contains("in 0 at 13:8")).collect::<Vec<_>>().join("\n");
        assert_eq!(named(&records), named(&calls));
    }
}

/// The marks change nothing of the code, before and after the optimizer
/// (but in `narrow`, which keeps whole what a debugger shows: so it is of
/// the C of RYVEX too).
#[test]
fn the_code_is_that_without_marks() {
    let without = plain(HAND);
    let layout = Arch::X86_64.data_layout();
    for exact in [true, false] {
        let with = import(HAND, exact).module;
        assert_eq!(bare(&with), without.to_string());
        assert!(with.functions.iter().any(|f| f.has_debug()));
        if exact {
            continue;
        }
        for level in [Level::O1, Level::O2] {
            let mut pipeline = Pipeline::level(level);
            pipeline.passes.retain(|p| *p != "narrow");
            let (mut a, mut b) = (with.clone(), without.clone());
            ryvex_opt::optimize_pipeline(&mut a, &pipeline, layout);
            ryvex_opt::optimize_pipeline(&mut b, &pipeline, layout);
            assert_eq!(bare(&a), b.to_string());
        }
    }
}

/// Without `parse_debug`, the metadata is not read.
#[test]
fn nothing_is_read_that_is_not_asked_for() {
    let module = ryvex_llvm::parse(HAND).unwrap();
    assert!(module.debug.is_none());
    assert!(!plain(HAND).functions.iter().any(|f| f.has_debug()));
    let bare = "define i32 @f(i32 %x) {\n  ret i32 %x\n}\n";
    assert!(import(bare, true).debug.is_none() && import(bare, false).debug.is_none());
}

/// The program is that without debugging information, whatever is done to
/// its metadata.
fn sound(text: &str) {
    let without = plain(text).to_string();
    for exact in [true, false] {
        let mut module = import(text, exact).module;
        assert_eq!(bare(&module), without, "{text}");
        ryvex_opt::optimize(&mut module, if exact { Level::O0 } else { Level::O2 });
    }
}

#[test]
fn damaged_metadata() {
    let (code, nodes) = HAND.split_at(HAND.find("!llvm.dbg.cu").unwrap());
    let nodes: Vec<&str> = nodes.lines().collect();
    // Each node left out, empty, or another.
    for i in 0..nodes.len() {
        let name = nodes[i].split(" = ").next().unwrap();
        for new in
            ["", "!{}", "!{null}", "!{!10}", "!DILocation(line: 3, scope: !26)", "distinct !DISubprogram()", "!\"x\""]
        {
            if name.starts_with("!llvm") && !new.starts_with("!{") {
                continue;
            }
            let line = if new.is_empty() { String::new() } else { format!("{name} = {new}") };
            let mut nodes: Vec<&str> = nodes.clone();
            nodes[i] = &line;
            sound(&format!("{code}{}\n", nodes.join("\n")));
        }
    }
    // The names of nodes and the numbers changed for others.
    let mut state = 88172645463325252u64;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    for _ in 0..400 {
        let mut nodes: Vec<String> = nodes.iter().map(|n| n.to_string()).collect();
        for _ in 0..1 + random(6) {
            let i = 2 + random(nodes.len() - 2);
            let (name, value) = nodes[i].split_once(" = ").map(|(a, b)| (a.to_string(), b.to_string())).unwrap();
            let words: Vec<&str> = value.split_inclusive([' ', ',', '(', ')']).collect();
            let at = random(words.len());
            let new = match random(5) {
                0 => format!("!{}", random(33)),
                1 => "null".to_string(),
                2 => "18446744073709551615".to_string(),
                3 => "-1".to_string(),
                _ => "\"text\"".to_string(),
            };
            let end = words[at].trim_start_matches(|c: char| !matches!(c, ' ' | ',' | '(' | ')'));
            // Only what is after `field: `, so that the file is still one of
            // LLVM IR for its lexer.
            if at > 0 && words[at - 1].ends_with(": ")
                || at > 1 && words[at - 1].ends_with(' ') && !words[at].contains('(')
            {
                let mut words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
                words[at] = format!("{new}{end}");
                nodes[i] = format!("{name} = {}", words.concat());
            }
        }
        let text = format!("{code}{}\n", nodes.join("\n"));
        if ryvex_llvm::parse(&text).is_ok() {
            sound(&text);
        }
    }
}

/// Scopes and inlined calls that go round, or that are a hundred thousand
/// deep.
#[test]
fn a_graph_without_end() {
    sound(&HAND.replace("!16 = distinct !DILexicalBlock(scope: !10", "!16 = distinct !DILexicalBlock(scope: !16"));
    sound(&HAND.replace("column: 8, scope: !16)", "column: 8, scope: !27, inlinedAt: !26)"));
    let deep = 100_000;
    let mut blocks =
        HAND.replace("!16 = distinct !DILexicalBlock(scope: !10", "!16 = distinct !DILexicalBlock(scope: !1000");
    let mut calls = HAND.replace("column: 8, scope: !16)", "column: 8, scope: !27, inlinedAt: !1000)");
    for i in 1000..1000 + deep {
        let next = if i + 1 == 1000 + deep { 10 } else { i + 1 };
        blocks += &format!("!{i} = distinct !DILexicalBlock(scope: !{next}, file: !1, line: 1)\n");
        let at = if next == 10 { "scope: !10".to_string() } else { format!("scope: !27, inlinedAt: !{next}") };
        calls += &format!("!{i} = distinct !DILocation(line: 1, {at})\n");
    }
    let start = std::time::Instant::now();
    sound(&blocks);
    sound(&calls);
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}
