//! Hot reload: a program runs in the JIT, and @step is replaced between two
//! iterations of its loop, from a callback of the loop itself, so that the
//! moment of the swap is the same at each run.

use ryvex_ir::parse;
use ryvex_jit::hot::{DataChange, HotBuilder, HotJit, ReloadOptions, Report};
use std::cell::RefCell;

fn native() -> bool {
    matches!(ryvex_codegen::Arch::host(), Some(ryvex_codegen::Arch::X86_64 | ryvex_codegen::Arch::Aarch64))
        && cfg!(target_os = "linux")
}

unsafe extern "C" {
    fn malloc(size: usize) -> *mut std::ffi::c_void;
    fn snprintf(buf: *mut u8, size: usize, format: *const u8, ...) -> i32;
}

/// The builder of the tests: the host's @tick, and the functions of the C
/// library found with `dlsym`; a statically linked test (the C library of
/// musl, as under qemu-aarch64) finds none, and is given @malloc.
fn builder() -> HotBuilder {
    let b = HotBuilder::new().define("tick", tick as extern "C" fn(i64) as usize).process_symbols(true);
    if cfg!(target_feature = "crt-static") {
        return b.define("malloc", malloc as unsafe extern "C" fn(usize) -> *mut std::ffi::c_void as usize);
    }
    b
}

/// @main calls @step(i) for i in 0..10, writes each result in @log, and
/// calls the host's @tick(i) after each; @step counts its calls in @counter
/// and adds to a word of the heap that @main allocates.
const MAIN: &str = r#"
data mut @log align 8 = zeroes 80
data mut @heap align 8 = zeroes 8

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 8
  v1:ptr = call @malloc(v0)
  v2:i64 = iconst 0
  store v2, v1
  v3:ptr = addr @heap
  store v1, v3
  v4:ptr = addr @log
  v5:i64 = bitcast v4
  v6:i64 = iconst 10
  v7:i64 = iconst 1
  jump b1
b1:
  v8:i64 = phi [b0: v2], [b2: v9]
  v10:i8 = icmp slt v8, v6
  br v10, b2, b3
b2:
  v11:i64 = call @step(v8)
  v14:i64 = mul v8, v0
  v15:i64 = add v5, v14
  v16:ptr = bitcast v15
  store v11, v16
  call @tick(v8)
  v9:i64 = add v8, v7
  jump b1
b3:
  v17:ptr = load v3
  v18:i64 = load v17
  ret v18
}
"#;

/// counter += 1; *heap += i; returns counter.
const STEP_1: &str = r#"
data mut @counter align 8 = zeroes 8

fn @step(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @counter
  v2:i64 = load v1
  v3:i64 = iconst 1
  v4:i64 = add v2, v3
  store v4, v1
  v5:ptr = addr @heap
  v6:ptr = load v5
  v7:i64 = load v6
  v8:i64 = add v7, v0
  store v8, v6
  ret v4
}
"#;

/// counter += 10; *heap += 100 * i; returns counter. The initial value of
/// @counter changes too: the running value must be kept.
const STEP_2: &str = r#"
data mut @counter align 8 = "\x07\x00\x00\x00\x00\x00\x00\x00"

fn @step(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = addr @counter
  v2:i64 = load v1
  v3:i64 = iconst 10
  v4:i64 = add v2, v3
  store v4, v1
  v5:ptr = addr @heap
  v6:ptr = load v5
  v7:i64 = load v6
  v9:i64 = iconst 100
  v10:i64 = mul v0, v9
  v8:i64 = add v7, v10
  store v8, v6
  ret v4
}
"#;

/// @step with a second parameter, the amount to add to the counter; @main
/// passes 3.
const STEP_WIDE: &str = r#"
data mut @counter align 8 = zeroes 8

fn @step(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v11:i64 = param 1
  v1:ptr = addr @counter
  v2:i64 = load v1
  v4:i64 = add v2, v11
  store v4, v1
  v5:ptr = addr @heap
  v6:ptr = load v5
  v7:i64 = load v6
  v8:i64 = add v7, v0
  store v8, v6
  ret v4
}
"#;

fn module(step: &str) -> ryvex_ir::Module {
    parse::module(&format!("{MAIN}{step}")).unwrap()
}

/// [`MAIN`], calling `@step(i, 3)`, and [`STEP_WIDE`].
fn wide_text() -> String {
    let main = MAIN
        .replace("call @step(v8)", "call @step(v8, v20)")
        .replace("  v7:i64 = iconst 1\n", "  v7:i64 = iconst 1\n  v20:i64 = iconst 3\n");
    format!("{main}{STEP_WIDE}")
}

fn wide_module() -> ryvex_ir::Module {
    parse::module(&wide_text()).unwrap()
}

thread_local! {
    static HOT: RefCell<Option<HotJit>> = const { RefCell::new(None) };
    /// The iteration after which @tick reloads, and the module it loads.
    static PLAN: RefCell<Option<(i64, ryvex_ir::Module, ReloadOptions)>> = const { RefCell::new(None) };
    static REPORTS: RefCell<Vec<Result<Report, String>>> = const { RefCell::new(vec![]) };
}

extern "C" fn tick(i: i64) {
    let plan = PLAN.with(|p| p.borrow().as_ref().filter(|(at, ..)| *at == i).map(|(_, m, o)| (m.clone(), *o)));
    if let Some((m, options)) = plan {
        let r = HOT.with(|h| h.borrow_mut().as_mut().unwrap().reload_with(&m, options).map_err(|e| e.0));
        REPORTS.with(|r2| r2.borrow_mut().push(r));
    }
}

/// Loads `m`, runs @main with a reload planned after iteration `at`, and
/// gives what @main returned and the log.
fn run(m: &ryvex_ir::Module, plan: Option<(i64, ryvex_ir::Module, ReloadOptions)>) -> (i64, Vec<i64>) {
    let builder = builder();
    let (jit, report) = builder.load(m).unwrap();
    assert_eq!(report.version, 0);
    HOT.with(|h| *h.borrow_mut() = Some(jit));
    PLAN.with(|p| *p.borrow_mut() = plan);
    REPORTS.with(|r| r.borrow_mut().clear());
    run_main()
}

/// Runs @main of the module loaded (through its slot), and reads @log.
fn run_main() -> (i64, Vec<i64>) {
    // SAFETY: @main takes nothing and returns an i64; the HotJit outlives the call.
    let main: extern "C" fn() -> i64 = HOT.with(|h| unsafe { h.borrow().as_ref().unwrap().get("main") }.unwrap());
    let code = main();
    (code, read_words("log", 10))
}

fn read_words(name: &str, n: usize) -> Vec<i64> {
    HOT.with(|h| {
        let a = h.borrow().as_ref().unwrap().address(name).unwrap();
        // SAFETY: the object holds n words, mapped while the HotJit lives.
        (0..n).map(|i| unsafe { *((a + 8 * i) as *const i64) }).collect()
    })
}

fn reports() -> Vec<Result<Report, String>> {
    REPORTS.with(|r| r.borrow().clone())
}

#[test]
fn swaps_a_function_while_the_program_runs() {
    if !native() {
        return;
    }
    let (code, log) = run(&module(STEP_1), None);
    assert_eq!(log, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(code, 45);

    // The swap after the fifth call: the counter goes on from 5, by 10, and
    // the word of the heap from 0 + 1 + 2 + 3 + 4.
    let (code, log) = run(&module(STEP_1), Some((4, module(STEP_2), ReloadOptions::default())));
    assert_eq!(log, [1, 2, 3, 4, 5, 15, 25, 35, 45, 55]);
    assert_eq!(code, 10 + 100 * (5 + 6 + 7 + 8 + 9));
    assert_eq!(read_words("counter", 1), [55]);
    let rs = reports();
    let report = rs[0].as_ref().unwrap();
    assert_eq!(report.version, 1);
    let compiled: Vec<&str> = report.compiled.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(compiled, ["step"], "{report}");
    assert_eq!(report.compiled[0].reasons, ["its own code changed"]);
    assert!(report.unchanged.contains(&"main".to_string()));
    assert_eq!(report.data, [("counter".to_string(), DataChange::ValueKept)]);
    let text = report.to_string();
    assert!(text.contains("@step changed: its own code changed"), "{text}");
    assert!(text.contains("@counter: its initial value changed; the running value is kept"), "{text}");

    // The same module again: nothing to compile.
    let again = HOT.with(|h| h.borrow_mut().as_mut().unwrap().reload(&module(STEP_2)).unwrap());
    assert!(again.compiled.is_empty() && again.is_empty(), "{again}");
    assert_eq!(again.version, 2);
}

#[test]
fn refuses_a_global_whose_layout_changed() {
    if !native() {
        return;
    }
    let wide = STEP_1.replace("@counter align 8 = zeroes 8", "@counter align 8 = zeroes 16");
    let (_, log) = run(&module(STEP_1), Some((4, module(&wide), ReloadOptions::default())));
    // Refused: the program went on with the first @step.
    assert_eq!(log, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let rs = reports();
    let error = rs[0].as_ref().unwrap_err();
    assert!(error.contains("@counter: its layout changed (size 8 then 16)"), "{error}");
    HOT.with(|h| assert_eq!(h.borrow().as_ref().unwrap().version(), 0));

    // Asked to reinitialize: @counter gets new memory, and @step, which
    // names it, is compiled again although its own code did not change.
    let reinit = ReloadOptions { reinitialize: true };
    let (_, log) = run(&module(STEP_1), Some((4, module(&wide), reinit)));
    assert_eq!(log, [1, 2, 3, 4, 5, 1, 2, 3, 4, 5]);
    let rs = reports();
    let report = rs[0].as_ref().unwrap();
    assert_eq!(report.compiled.len(), 1, "{report}");
    assert_eq!(report.compiled[0].name, "step");
    assert!(matches!(&report.data[..], [(name, DataChange::Moved(_))] if name == "counter"), "{report}");

    // The same layout, reinitialized in place: the counter starts again at 7.
    let seven = module(STEP_2).data.into_iter().find(|d| d.name == "counter").unwrap();
    let mut m = module(STEP_1);
    *m.data.iter_mut().find(|d| d.name == "counter").unwrap() = seven;
    let (_, log) = run(&module(STEP_1), Some((4, m, reinit)));
    assert_eq!(log, [1, 2, 3, 4, 5, 8, 9, 10, 11, 12]);
    assert_eq!(reports()[0].as_ref().unwrap().data, [("counter".to_string(), DataChange::Reinitialized)]);
}

#[test]
fn a_new_signature_gets_a_new_slot() {
    if !native() {
        return;
    }
    // @step takes a second argument, and @main passes it. The @main running
    // keeps calling the @step of its own signature, then a new @main calls
    // the new one.
    let (code, log) = run(&module(STEP_1), Some((4, wide_module(), ReloadOptions::default())));
    assert_eq!(log, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(code, 45);
    let rs = reports();
    let report = rs[0].as_ref().unwrap();
    let step = report.compiled.iter().find(|r| r.name == "step").unwrap();
    assert_eq!(step.new_signature.as_deref(), Some("(i64, i64) -> i64"));
    let main = report.compiled.iter().find(|r| r.name == "main").unwrap();
    assert!(main.reasons.contains(&"the signature or attributes of @step changed".to_string()), "{report}");
    let (code, log) = run_main();
    assert_eq!(log, [13, 16, 19, 22, 25, 28, 31, 34, 37, 40]);
    assert_eq!(code, 45);
}

#[test]
fn refuses_a_new_signature_when_the_address_is_taken() {
    if !native() {
        return;
    }
    let table = "data @table align 8 = zeroes 8 { 0: @step }\n";
    let old = parse::module(&format!("{MAIN}{STEP_1}{table}")).unwrap();
    let new = parse::module(&format!("{}{table}", wide_text())).unwrap();
    let (_, log) = run(&old, Some((4, new, ReloadOptions::default())));
    assert_eq!(log, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let rs = reports();
    let error = rs[0].as_ref().unwrap_err();
    assert!(
        error.contains("@step: its signature changed from (i64) -> i64 to (i64, i64) -> i64, and its address is taken"),
        "{error}"
    );
}

#[test]
fn every_call_goes_through_the_slot() {
    if !native() {
        return;
    }
    // @malloc and @tick are not defined without the builder.
    let error = HotJit::load(&module(STEP_1)).err().unwrap().0;
    assert!(error.contains("undefined symbol"), "{error}");
    let builder = builder();
    let (mut jit, _) = builder.load(&module(STEP_1)).unwrap();
    // The address of @step is its stub, the same after a reload.
    let before = jit.address("step").unwrap();
    let report = jit.reload(&module(STEP_2)).unwrap();
    assert_eq!(report.compiled.len(), 1);
    assert_eq!(jit.address("step"), Some(before));
    // SAFETY: @step takes and returns an i64; @heap points nowhere yet, so
    // set it to a word of ours first.
    let mut word = 0i64;
    let heap = jit.address("heap").unwrap();
    unsafe { *(heap as *mut usize) = &mut word as *mut i64 as usize };
    let step: extern "C" fn(i64) -> i64 = unsafe { jit.get("step") }.unwrap();
    assert_eq!(step(2), 10);
    assert_eq!(word, 200);
}

#[test]
fn read_only_data_that_changes_moves_with_what_points_to_it() {
    if !native() {
        return;
    }
    let text = |k: u8| {
        format!(
            r#"
data @k align 8 = "\x{k:02x}\x00\x00\x00\x00\x00\x00\x00"
data @pk align 8 = zeroes 8 {{ 0: @k }}

export fn @direct() -> i64 {{
b0:
  v0:ptr = addr @k
  v1:i64 = load v0
  ret v1
}}

export fn @through() -> i64 {{
b0:
  v0:ptr = addr @pk
  v1:ptr = load v0
  v2:i64 = load v1
  ret v2
}}
"#
        )
    };
    let (mut jit, _) = HotJit::load(&parse::module(&text(2)).unwrap()).unwrap();
    // SAFETY: both take nothing and return an i64.
    let direct: extern "C" fn() -> i64 = unsafe { jit.get("direct") }.unwrap();
    let through: extern "C" fn() -> i64 = unsafe { jit.get("through") }.unwrap();
    assert_eq!((direct(), through()), (2, 2));
    let report = jit.reload(&parse::module(&text(3)).unwrap()).unwrap();
    assert_eq!((direct(), through()), (3, 3), "{report}");
    let reasons = |name: &str| report.compiled.iter().find(|r| r.name == name).unwrap().reasons.clone();
    assert_eq!(reasons("direct"), ["@k changed, and it reads it"]);
    assert_eq!(reasons("through"), ["@pk moved to new memory"]);
    assert_eq!(
        report.data,
        [
            ("k".to_string(), DataChange::Moved("its contents changed".into())),
            ("pk".to_string(), DataChange::Moved("it points to @k, which moved".into()))
        ]
    );
}

#[test]
fn a_function_compiled_again_calls_the_others_through_their_slots() {
    if !native() {
        return;
    }
    // @twice is compiled again, @one is not: the new @twice calls the slot
    // of @one, in the first chunk (on AArch64, through a veneer of its own
    // chunk); a change of @one then reaches it through that slot.
    let text = |k: i64, one: i64| {
        format!(
            r#"
fn @one() -> i64 {{
b0:
  v0:i64 = iconst {one}
  ret v0
}}

export fn @twice() -> i64 {{
b0:
  v0:i64 = call @one()
  v1:i64 = call @one()
  v2:i64 = add v0, v1
  v3:i64 = iconst {k}
  v4:i64 = mul v2, v3
  ret v4
}}
"#
        )
    };
    let (mut jit, _) = HotJit::load(&parse::module(&text(1, 5)).unwrap()).unwrap();
    // SAFETY: @twice takes nothing and returns an i64.
    let twice: extern "C" fn() -> i64 = unsafe { jit.get("twice") }.unwrap();
    assert_eq!(twice(), 10);
    let report = jit.reload(&parse::module(&text(3, 5)).unwrap()).unwrap();
    let compiled: Vec<&str> = report.compiled.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(compiled, ["twice"], "{report}");
    assert_eq!(twice(), 30);
    let report = jit.reload(&parse::module(&text(3, 7)).unwrap()).unwrap();
    let compiled: Vec<&str> = report.compiled.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(compiled, ["one"], "{report}");
    assert_eq!(twice(), 42);
}

/// A C program whose @main calls a variadic function through a pointer, with
/// a double and a vector of 16 bytes among the variable arguments: on x86-64
/// the call goes through the image helper `__ryvex_sysv_call`, that the JIT
/// adds to the chunk, and @main prints the sum in @out with `snprintf`.
const VARIADIC_C: &str = r#"
typedef float v4f __attribute__((vector_size(16)));
typedef __builtin_va_list va_list;
int snprintf(char *, unsigned long, const char *, ...);

char out[64];

double mix(int n, ...) {
    va_list ap;
    __builtin_va_start(ap, n);
    double d = __builtin_va_arg(ap, double);
    v4f v = __builtin_va_arg(ap, v4f);
    long k = __builtin_va_arg(ap, long);
    v4f w = __builtin_va_arg(ap, v4f);
    __builtin_va_end(ap);
    return n * 1000.0 + d + (v[0] + 2 * v[1] + 3 * v[2] + 4 * v[3]) + k * 100.0 + w[3] * 10000.0;
}

double (*volatile through)(int, ...) = mix;

int main(void) {
    v4f v = {1.0f, 2.0f, 3.0f, 4.0f};
    v4f w = {0.0f, 0.0f, 0.0f, 5.0f};
    double r = through(3, 0.25, v, 7L, w);
    return snprintf(out, sizeof out, "mix = %.2f", r);
}
"#;

#[test]
fn a_c_program_calls_a_variadic_function_through_a_pointer() {
    if !native() {
        return;
    }
    let arch = ryvex_codegen::Arch::host().unwrap();
    for level in [ryvex_c::Level::O0, ryvex_c::Level::O2] {
        let m = ryvex_c::compile_str("variadic.c", VARIADIC_C, &ryvex_c::Options::new(arch, level))
            .unwrap_or_else(|e| panic!("{e:?}"));
        // The C library of a static test is not found by `dlsym`.
        let snprintf = snprintf as unsafe extern "C" fn(*mut u8, usize, *const u8, ...) -> i32;
        let (jit, _) = builder().define("snprintf", snprintf as usize).load(&m).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: @main takes nothing and returns an i32.
        let main: extern "C" fn() -> i32 = unsafe { jit.get("main") }.unwrap();
        let n = main();
        let out = jit.address("out").unwrap() as *const u8;
        // SAFETY: @out holds 64 bytes, of which @main wrote `n` and a nul.
        let text = unsafe { std::slice::from_raw_parts(out, n as usize) };
        // 3000 + 0.25 + 30 + 700 + 50000
        assert_eq!(std::str::from_utf8(text).unwrap(), "mix = 53730.25", "{level:?}");
    }
}

/// A function replaced is replaced for the callers of its other name too,
/// and a weak definition is one as the others.
#[test]
fn another_name_goes_through_the_slot_of_its_target() {
    if !native() {
        return;
    }
    let module = |k: i64| {
        let text = format!(
            "extern weak @absent
export alias @other = @step
weak fn @step() -> i64 {{
b0:
  v0:i64 = iconst {k}
  ret v0
}}
export fn @twice() -> i64 {{
b0:
  v0:ptr = addr @absent
  v1:ptr = iconst 0
  v2:i8 = icmp ne v0, v1
  v3:i64 = call @other()
  v4:i64 = call @step()
  v5:i64 = add v3, v4
  v7:i64 = zext v2
  v6:i64 = add v5, v7
  ret v6
}}
"
        );
        parse::module(&text).unwrap()
    };
    let (mut jit, _) = HotBuilder::new().load(&module(4)).unwrap();
    // SAFETY: the signatures match the IR.
    let twice: extern "C" fn() -> i64 = unsafe { jit.get("twice") }.unwrap();
    let other: extern "C" fn() -> i64 = unsafe { jit.get("other") }.unwrap();
    assert_eq!((twice(), other()), (8, 4));
    jit.reload(&module(5)).unwrap();
    assert_eq!((twice(), other()), (10, 5));
}
