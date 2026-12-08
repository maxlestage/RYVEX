#!/bin/sh
# Builds every program in tests/programs twice, with the RYVEX backend and
# with rustc's default (LLVM) backend, runs both and compares their standard
# output and exit status. Prints a pass/fail table; exits non-zero if any
# program fails.
#
# Usage: tests/run.sh [program-name ...]
# The backend must already be built (`cargo build` in this directory); set
# RYVEX_BACKEND to use another build of it, and RYVEX_OPT_LEVEL to build
# with another optimization level (default 0).
#
# RYVEX_TARGET builds for another target than the host and runs the programs
# under the emulator of its architecture: aarch64-unknown-linux-musl with
# qemu-aarch64, riscv64gc-unknown-linux-musl with qemu-riscv64. The target
# must be installed (`rustup target add` for the toolchain of
# rust-toolchain.toml); the programs are linked statically by rust-lld, with
# the C library the target comes with.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
rustc="rustc +$toolchain"
flags="--edition 2024 -C panic=abort -C opt-level=${RYVEX_OPT_LEVEL:-0}"

# What runs a program: nothing on the host, an emulator for another target.
run=""
target=${RYVEX_TARGET:-}
if [ -n "$target" ]; then
    flags="$flags --target $target -C linker=rust-lld"
    case $target in
        aarch64-*-linux-musl) run="qemu-aarch64" ;;
        riscv64*-linux-musl)
            run="qemu-riscv64"
            # This target links to a shared C library unless told otherwise.
            flags="$flags -C target-feature=+crt-static"
            ;;
        *)
            echo "RYVEX_TARGET: no way to build and run for $target here" >&2
            exit 2
            ;;
    esac
    if ! command -v "$run" >/dev/null 2>&1; then
        echo "$run not found: it runs the programs built for $target" >&2
        exit 2
    fi
fi

if [ ! -f "$backend" ]; then
    echo "backend not found: $backend (run cargo build in rustc_codegen_ryvex first)" >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-tests.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM

if [ $# -gt 0 ]; then
    programs=""
    for name in "$@"; do
        programs="$programs $here/programs/${name%.rs}.rs"
    done
else
    programs=$(ls "$here"/programs/*.rs)
fi

pass=0
fail=0
table=""
for src in $programs; do
    name=$(basename "$src" .rs)
    dir="$work/$name"
    mkdir -p "$dir/llvm" "$dir/ryvex"

    # Each build runs in its own directory so that intermediate files do not
    # collide.
    (cd "$dir/llvm" && $rustc $flags "$src" -o prog) >"$dir/llvm.log" 2>&1
    llvm_built=$?
    (cd "$dir/ryvex" && $rustc -Zcodegen-backend="$backend" $flags "$src" -o prog) >"$dir/ryvex.log" 2>&1
    ryvex_built=$?

    status="PASS"
    detail=""
    if [ $llvm_built -ne 0 ]; then
        status="SKIP"
        detail="the LLVM build failed"
    elif [ $ryvex_built -ne 0 ]; then
        status="FAIL"
        detail="the RYVEX build failed"
        sed 's/^/    /' "$dir/ryvex.log" | head -n 20 >&2
    else
        $run "$dir/llvm/prog" >"$dir/llvm.out" 2>/dev/null
        llvm_code=$?
        $run "$dir/ryvex/prog" >"$dir/ryvex.out" 2>/dev/null
        ryvex_code=$?
        if [ $llvm_code -ne $ryvex_code ]; then
            status="FAIL"
            detail="exit status $ryvex_code, expected $llvm_code"
        elif ! cmp -s "$dir/llvm.out" "$dir/ryvex.out"; then
            status="FAIL"
            detail="output differs"
            diff "$dir/llvm.out" "$dir/ryvex.out" | head -n 20 | sed 's/^/    /' >&2
        else
            lines=$(wc -l <"$dir/llvm.out" | tr -d ' ')
            detail="exit status $ryvex_code, $lines lines of output"
        fi
        if grep -q "^warning: RYVEX" "$dir/ryvex.log"; then
            detail="$detail (with RYVEX warnings)"
        fi
    fi

    case $status in
        PASS) pass=$((pass + 1)) ;;
        *) fail=$((fail + 1)) ;;
    esac
    table="$table$(printf '%-16s %-5s %s' "$name" "$status" "$detail")
"
done

printf '\n%-16s %-5s %s\n' "program" "result" "details"
printf '%s\n' "----------------------------------------------------------------"
printf '%s' "$table"
printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ $fail -eq 0 ]
