#!/bin/sh
# Programs of several crates, whose code meets in the linker: thread-local
# statics of a library reached by generic functions compiled in the program,
# trait objects and constants shared, and panics caught across crates. The
# library is linked in the program (rlib) and, on the host, as a shared one
# of Rust (dylib), as one of C loaded while the program runs (cdylib), and
# there is one of macros, which rustc itself loads (proc-macro).
#
# Usage: tests/libraries.sh
# As tests/run.sh: RYVEX_BACKEND, RYVEX_OPT_LEVEL (default 0), RYVEX_TARGET,
# RYVEX_RUN.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
target=${RYVEX_TARGET:-}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
flags="--edition 2024 -C opt-level=${RYVEX_OPT_LEVEL:-0}"
run=""
if [ -n "$target" ]; then
    flags="$flags --target $target -C linker=rust-lld -C linker-flavor=ld.lld"
    case $target in
        aarch64-*-linux-musl) run="qemu-aarch64" ;;
        riscv64*-linux-musl)
            run="qemu-riscv64"
            # This target links to a shared C library unless told otherwise.
            flags="$flags -C target-feature=+crt-static"
            ;;
        loongarch64-*-linux-musl)
            run="qemu-loongarch64"
            flags="$flags -C target-feature=+crt-static"
            ;;
        powerpc64le-*-linux-musl)
            run="qemu-ppc64le"
            # RYVEX's code has no TOC pointer; what the linker puts between
            # it and the C library must run on processors before POWER10.
            flags="$flags -C link-arg=--no-power10-stubs"
            ;;
        *)
            echo "RYVEX_TARGET: no way to build and run for $target here" >&2
            exit 2
            ;;
    esac
    run=${RYVEX_RUN:-$run}
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-libraries-tests.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM
cd "$work" || exit 2

cat >far.rs <<'EOF'
use std::cell::{Cell, RefCell};

thread_local! {
    static COUNT: Cell<u32> = const { Cell::new(3) };
    static ZERO: Cell<u64> = const { Cell::new(0) };
    static NAMES: RefCell<Vec<String>> = RefCell::new(vec!["first".to_string()]);
    static LAST: RefCell<Option<Box<dyn Shape>>> = const { RefCell::new(None) };
}

pub static mut TOTAL: u32 = 40;
pub static WORDS: [&str; 3] = ["zero", "one", "two"];

pub trait Shape {
    fn area(&self) -> u32;
    fn name(&self) -> String {
        "shape".into()
    }
}

pub struct Square(pub u32);

impl Shape for Square {
    fn area(&self) -> u32 {
        self.0 * self.0
    }
}

impl Drop for Square {
    fn drop(&mut self) {
        println!("square {} dropped", self.0);
    }
}

/// Generic: compiled in the crate that calls it, which reaches the
/// thread-local statics of this one.
pub fn visit<R>(name: &str, shape: Box<dyn Shape>, f: impl FnOnce(u32, usize, u64) -> R) -> R {
    COUNT.set(COUNT.get() + 1);
    ZERO.set(ZERO.get() + shape.area() as u64);
    LAST.with(|l| *l.borrow_mut() = Some(shape));
    let names = NAMES.with(|n| {
        n.borrow_mut().push(name.to_string());
        n.borrow().len()
    });
    f(COUNT.get(), names, ZERO.get())
}

pub fn last() -> u32 {
    LAST.with(|l| l.borrow().as_ref().map_or(0, |s| s.area()))
}

pub fn checked(at: usize) -> &'static str {
    WORDS[at]
}
EOF
cat >program.rs <<'EOF'
use far::{Shape, Square, TOTAL, WORDS, checked, last, visit};

struct Line;
impl Shape for Line {
    fn area(&self) -> u32 {
        0
    }
    fn name(&self) -> String {
        "line".into()
    }
}

fn main() {
    println!("{:?}", visit("a", Box::new(Square(5)), |c, n, z| (c, n, z)));
    std::thread::spawn(|| println!("{:?}", visit("b", Box::new(Square(2)), |c, n, z| c as u64 + n as u64 + z)))
        .join()
        .unwrap();
    println!("{} {}", visit("c", Box::new(Line), |c, n, z| c as u64 * n as u64 * z), last());
    unsafe { TOTAL += 2 };
    println!("{} {}", unsafe { TOTAL }, WORDS[2]);
    let shapes: [&dyn Shape; 2] = [&Square(3), &Line];
    println!("{:?}", shapes.iter().map(|s| (s.name(), s.area())).collect::<Vec<_>>());
    if cfg!(panic = "unwind") {
        std::panic::set_hook(Box::new(|_| {}));
        println!("{} {}", std::panic::catch_unwind(|| checked(7).len()).is_err(), checked(1));
    } else {
        println!("true {}", checked(1));
    }
}
EOF
cat >expected <<'EOF'
(4, 2, 25)
10
square 2 dropped
square 5 dropped
375 0
42 two
[("shape", 9), ("line", 0)]
true one
square 3 dropped
EOF
cat >macros.rs <<'EOF'
extern crate proc_macro;
use proc_macro::TokenStream;
use std::cell::Cell;

thread_local!(static SEEN: Cell<u32> = const { Cell::new(6) });

#[proc_macro]
pub fn seen(_: TokenStream) -> TokenStream {
    SEEN.set(SEEN.get() + 1);
    SEEN.get().to_string().parse().unwrap()
}

#[proc_macro_derive(Name)]
pub fn name(of: TokenStream) -> TokenStream {
    let of = of.to_string();
    let mut words = of.split(|c: char| !c.is_alphanumeric()).skip_while(|w| *w != "struct");
    let name = words.nth(1).unwrap();
    format!("impl {name} {{ fn name() -> &'static str {{ \"{name}\" }} }}").parse().unwrap()
}
EOF
cat >uses.rs <<'EOF'
#[derive(macros::Name)]
#[allow(dead_code)]
struct Point(u32);
fn main() {
    println!("{} {}", Point::name(), macros::seen!());
}
EOF
cat >shared.rs <<'EOF'
use std::cell::Cell;

pub static mut TOTAL: u32 = 3;
thread_local!(static COUNT: Cell<u32> = const { Cell::new(3) });

#[unsafe(no_mangle)]
pub extern "C" fn bump(at: usize) -> u32 {
    COUNT.set(COUNT.get() + 1);
    let caught = std::panic::catch_unwind(|| [10, 20, 30][at]).unwrap_or(1);
    unsafe {
        TOTAL += COUNT.get() + caught;
        TOTAL
    }
}
EOF
cat >loads.rs <<'EOF'
use std::ffi::{CStr, c_char, c_int, c_void};

unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

fn main() {
    unsafe {
        let library = dlopen(c"./libshared.so".as_ptr(), 2);
        if library.is_null() {
            println!("{:?}", CStr::from_ptr(dlerror()));
            return;
        }
        let bump: extern "C" fn(usize) -> u32 = std::mem::transmute(dlsym(library, c"bump".as_ptr()));
        println!("{} {}", bump(1), bump(2));
        println!("{}", std::thread::spawn(move || bump(5)).join().unwrap());
    }
}
EOF

pass=0
fail=0
# build ARGS...: rustc with the backend.
build() {
    # shellcheck disable=SC2086
    rustc "+$toolchain" $flags -Zcodegen-backend="$backend" "$@" >log 2>&1
}
# said NAME EXPECTED PROGRAM: what the program prints.
said() {
    name=$1
    printf '%s\n' "$2" >wanted
    shift 2
    if "$@" >out 2>>log && cmp -s wanted out; then
        echo "PASS  $name"
        pass=$((pass + 1))
    else
        echo "FAIL  $name"
        diff wanted out | head -n 10
        head -n 20 log
        fail=$((fail + 1))
    fi
}

for panic in unwind abort; do
    rm -f prog libfar.rlib
    build -C panic=$panic --crate-type rlib far.rs &&
        build -C panic=$panic --extern far=libfar.rlib program.rs -o prog
    # shellcheck disable=SC2086
    said "a library of the program, -C panic=$panic" "$(cat expected)" $run ./prog
done
if [ -z "$target" ]; then
    rm -f prog
    build -C prefer-dynamic --crate-type dylib far.rs &&
        build -C prefer-dynamic --extern far=libfar.so program.rs -o prog
    std=$(rustc "+$toolchain" --print target-libdir)
    said "a shared library of Rust" "$(cat expected)" env LD_LIBRARY_PATH=".:$std" ./prog
    rm -f prog
    build --crate-type proc-macro macros.rs && build --extern macros=libmacros.so uses.rs -o prog
    said "a library of macros" "Point 7" ./prog
    rm -f prog
    build -C panic=unwind --crate-type cdylib shared.rs && build loads.rs -o prog
    # 3 + 4 + 20, + 5 + 30; in another thread, + 4 + 1.
    said "a library loaded by a program" "$(printf '27 62\n67')" ./prog
fi
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
