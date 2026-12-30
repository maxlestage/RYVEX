#!/bin/sh
# What a debugger and the backtraces say of the programs of this backend,
# with `-C debuginfo` (src/debug), on tests/debug/shapes.rs:
#
#   1. the backtrace of a panic is the one of the same program built with
#      LLVM: the functions, those inlined, the files, the lines and the
#      columns, at each level of `-C debuginfo`, at -O0 and -O2;
#   2. the machine code is the same, byte for byte, with and without it
#      (but at -O0 with the variables, for which rustc itself asks for other
#      code, of LLVM too);
#   3. `llvm-dwarfdump --verify` finds nothing to say (when it is there);
#   4. gdb stops at the lines, and shows the variables, the types and the
#      calls (when it is there, for the processor of this machine).
#
# Usage: tests/debug.sh
# As tests/run.sh: RYVEX_BACKEND, RYVEX_TARGET.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
target=${RYVEX_TARGET:-}
flags="--edition 2024 -C codegen-units=1"
run=""
if [ -n "$target" ]; then
    flags="$flags --target $target -C linker=rust-lld -C target-feature=+crt-static"
    arch=${target%%-*}
    case $arch in
        "$(uname -m)") ;;
        riscv64gc) run=qemu-riscv64 ;;
        powerpc64le)
            run=qemu-ppc64le
            # As in tests/run.sh.
            flags="$flags -C link-arg=--no-power10-stubs"
            ;;
        *) run=qemu-$arch ;;
    esac
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-debug-tests.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM
cp "$here/debug/shapes.rs" "$work/shapes.rs"
cd "$work" || exit 2

pass=0
fail=0
check() {
    if [ "$1" = 0 ]; then
        pass=$((pass + 1))
        printf 'PASS  %s\n' "$2"
    else
        fail=$((fail + 1))
        printf 'FAIL  %s\n' "$2"
        [ -n "${3:-}" ] && [ -f "$3" ] && sed 's/^/    /' "$3" | head -n 40
    fi
}

find_tool() {
    for t in "$1" "$1-21" "$1-20" "$1-19" "$1-18"; do
        command -v "$t" >/dev/null 2>&1 && echo "$t" && return
    done
}
dwarfdump=$(find_tool llvm-dwarfdump)
objdump=$(find_tool llvm-objdump)

build() {
    out=$1
    shift
    rustc "+$toolchain" $flags "$@" shapes.rs -o "$out" >log 2>&1 && return
    head -n 40 log
    exit 1
}
ours="-Zcodegen-backend=$backend"

for level in 0 2; do
    build plain.o -C opt-level=$level --emit=obj "$ours"
    # One that does not know the processor compares nothing.
    [ -n "$objdump" ] && ! $objdump -d plain.o >/dev/null 2>&1 && objdump=""
    for info in line-tables-only 1 2; do
        what="-C opt-level=$level -C debuginfo=$info"
        build llvm -C opt-level=$level -C debuginfo=$info
        build ryvex -C opt-level=$level -C debuginfo=$info "$ours"
        build ryvex.o -C opt-level=$level -C debuginfo=$info --emit=obj "$ours"
        RUST_BACKTRACE=1 $run ./llvm >llvm.out 2>llvm.err
        code=$?
        RUST_BACKTRACE=1 $run ./ryvex >ryvex.out 2>ryvex.err
        # The number of the thread is another in each run; with the
        # lines alone, LLVM gives the short names of the functions, not RYVEX.
        [ $info = line-tables-only ] && names='s/^\( *[0-9]*: \).*/\1/' || names=''
        for x in llvm ryvex; do
            sed -e "s/^thread 'main' ([0-9]*)/thread 'main'/" -e "$names" $x.err >$x.txt
        done
        [ $code = 101 ] && grep -q "shapes.rs:[0-9]*:[0-9]" llvm.txt &&
            cmp -s llvm.out ryvex.out && cmp -s llvm.txt ryvex.txt
        check $? "$what: the backtrace is the one with LLVM" ryvex.txt
        if [ -n "$objdump" ] && [ $level$info != 02 ]; then
            for x in plain ryvex; do
                $objdump -dr $x.o | sed 1,3d >$x.code
            done
            [ -s plain.code ] && cmp -s plain.code ryvex.code
            check $? "$what: the machine code is the one without it"
        fi
        if [ -n "$dwarfdump" ]; then
            $dwarfdump --verify ryvex.o >verify 2>&1
            check $? "$what: the DWARF is sound" verify
        fi
    done
done

line() {
    grep -n "// $1\$" shapes.rs | cut -d: -f1
}
if [ -z "$run" ] && command -v gdb >/dev/null 2>&1; then
    build ryvex -C opt-level=0 -C debuginfo=2 "$ours"
    cat >script <<EOF
set pagination off
set confirm off
set width 0
break shapes.rs:$(line "in area")
break shapes.rs:$(line "in generic")
break shapes.rs:$(line "in the closure")
break shapes.rs:$(line "in main")
run
backtrace
info locals
print *p
continue
backtrace
info args
print total
delete 2
continue
print sum
print captured
continue
print shape
print square
print none
print color
print missing
print triple
print long
print name.vec.len
print numbers.len
print area
print COUNTER
ptype shape
ptype color
EOF
    gdb -q -nx -batch -x script ./ryvex >gdb.txt 2>&1
    missed=0
    while read -r wanted; do
        grep -qF -- "$wanted" gdb.txt
        found=$?
        check $found "gdb: $wanted"
        [ $found = 0 ] || missed=1
    done <<EOF
#0  shapes::Shape::area (self=
, scale=2) at shapes.rs:$(line "in area")
q = 1.5
= shapes::Point {x: 3, y: 2.5}
#0  shapes::generic<shapes::Color> (value=shapes::Color::Green, words=...) at shapes.rs:$(line "in generic")
= 0
words = &[&str] ["one", "two"]
= 3
= 8
= shapes::Shape::Circle(shapes::Point {x: 3, y: 2.5}, 1.5)
= shapes::Shape::Square{corner: shapes::Point {x: 1, y: 1}, side: 9}
= shapes::Shape::Nothing
= shapes::Color::Green
= core::option::Option<&shapes::Point>::None
= (1, 120 'x', true)
= [10, 20, 30]
= 42
= 99.5
type = enum shapes::Shape {
Square{corner: shapes::Point, side: u8},
type = enum shapes::Color {
EOF
    [ $missed = 0 ] || sed 's/^/    /' gdb.txt | cut -c1-300
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
