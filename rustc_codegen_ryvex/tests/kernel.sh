#!/bin/sh
# The code for x86_64-unknown-none, whose programs run without a system: no
# register of SSE, whose values are those of the program interrupted, and
# nothing written below rsp, where an interruption writes. The functions
# `extern "x86-interrupt"` are called as the processor calls them, in a
# program of the host. Then, for the host, each page of a large frame
# touched before the next.
#
# Usage: tests/kernel.sh
# As tests/run.sh, it takes the backend at RYVEX_BACKEND. Without the
# target (`rustup target add x86_64-unknown-none` for the toolchain of
# rust-toolchain.toml), it says so and stops, unless CI is set: there it fails.

set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-kernel.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM
failed=0
fail() { echo "FAIL $*"; failed=1; }

build() { # level, output, options...
    level=$1 out=$2
    shift 2
    rustc "+$toolchain" -Z codegen-backend="$backend" --edition 2024 -C panic=abort -C opt-level="$level" \
        --crate-type lib --emit obj "$@" "$here/kernel/code.rs" -o "$out"
}

if [ ! -d "$(rustc "+$toolchain" --print sysroot)/lib/rustlib/x86_64-unknown-none/lib" ]; then
    echo "x86_64-unknown-none is not installed for $toolchain"
    [ -z "${CI:-}" ]
    exit
fi
for level in 0 1 2 3; do
    build "$level" "$work/none.o" --target x86_64-unknown-none 2>"$work/err" || fail "-O$level: $(cat "$work/err")"
    [ -s "$work/err" ] && fail "-O$level says: $(cat "$work/err")"
    objdump -d "$work/none.o" >"$work/none.s"
    for f in copy ones leaf large; do
        grep -q "<$f>:" "$work/none.s" || fail "-O$level: no $f"
    done
    grep -q '%[xyz]mm' "$work/none.s" && fail "-O$level: a register of SSE"
    grep -q -- '-0x[0-9a-f]*(%rsp)' "$work/none.s" && fail "-O$level: below rsp"
    # (What it names of the library `core` is for the panics.)
    cc -O1 -fno-pie -no-pie -Wl,--unresolved-symbols=ignore-all -DOUTSIDE "$root/../crates/ryvex-cli/tests/asm/interrupt.c" "$work/none.o" \
        -o "$work/interrupt" && "$work/interrupt" >"$work/said" || fail "-O$level: an interruption: $(cat "$work/said")"
done
build 2 "$work/host.o" --target x86_64-unknown-linux-gnu 2>"$work/err" && fail "an interruption with SSE"
grep -q "would change the registers of SSE" "$work/err" || fail "with SSE: $(cat "$work/err")"
build 2 "$work/host.o" --target x86_64-unknown-linux-gnu --cfg host || fail "the host"
objdump -d "$work/host.o" >"$work/host.s"
[ "$(grep -A30 '<large>:' "$work/host.s" | grep -c 'test *%eax,(%rsp)')" = 4 ] || fail "the pages of a large frame"
grep -A20 '<leaf>:' "$work/host.s" | grep -q -- '-0x[0-9a-f]*(%rsp)' || fail "the host leaves the red zone"
[ $failed = 0 ] && echo "kernel: passed"
exit $failed
