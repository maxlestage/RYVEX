#!/bin/sh
# Builds every program in tests/programs twice, with the RYVEX backend and
# with rustc's default (LLVM) backend, runs both and compares their standard
# output, their standard error and their exit status. Prints a pass/fail
# table; exits non-zero if any program fails.
#
# Usage: tests/run.sh [program-name ...]
# The backend must already be built (`cargo build` in this directory); set
# RYVEX_BACKEND to use another build of it, and RYVEX_OPT_LEVEL to build
# with another optimization level (default 0).
#
# RYVEX_PANIC is the panic strategy, `abort` (the default) or `unwind`. With
# `unwind` the programs of tests/unwind are built too: panics caught, thrown
# again, that cross threads, that abort where they must.
#
# RYVEX_TARGET builds for another target than the host and runs the programs
# under the emulator of its architecture: aarch64-unknown-linux-musl with
# qemu-aarch64, riscv64gc-unknown-linux-musl with qemu-riscv64,
# loongarch64-unknown-linux-musl with qemu-loongarch64,
# powerpc64le-unknown-linux-musl with qemu-ppc64le. The target must be
# installed (`rustup target add` for the toolchain of rust-toolchain.toml);
# the programs are linked statically by rust-lld, with the C library and
# the unwinder the target comes with.
#
# A program with a line `//@ x86_64: FLAGS` (fma_feature.rs: `-C
# target-feature=+fma`, fma_cpu.rs: `-C target-cpu=haswell`) is built with
# FLAGS by both backends when it is built for this host and the host is an
# x86-64, and skipped there when the processor has no FMA to run it.
#
# A program with a C file of the same name (variadic_structs.c) is linked
# with that file, compiled by clang for the target: the first of clang,
# clang-21 ... clang-17 that compiles it. Without one it is skipped.

set -u

# The message of a panic, without a backtrace: its frames depend on what
# each backend inlines.
export RUST_BACKTRACE=0

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
rustc="rustc +$toolchain"
panic=${RYVEX_PANIC:-abort}
case $panic in
    abort | unwind) ;;
    *)
        echo "RYVEX_PANIC: abort or unwind, not $panic" >&2
        exit 2
        ;;
esac
flags="--edition 2024 -C panic=$panic -C opt-level=${RYVEX_OPT_LEVEL:-0}"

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

# Compiles the C file of a program for the target into an object; fails if
# no clang can.
c_object() {
    triple=""
    [ -n "$target" ] && triple="--target=$(echo "$target" | sed 's/^riscv64gc-/riscv64-/')"
    for cc in clang clang-21 clang-20 clang-19 clang-18 clang-17; do
        command -v "$cc" >/dev/null 2>&1 || continue
        $cc $triple -O1 -fPIC -ffreestanding -fno-stack-protector -c "$1" -o "$2" 2>/dev/null && return 0
    done
    return 1
}

dirs="$here/programs"
[ "$panic" = unwind ] && dirs="$dirs $here/unwind"
if [ $# -gt 0 ]; then
    programs=""
    for name in "$@"; do
        found=""
        for d in $dirs; do
            [ -f "$d/${name%.rs}.rs" ] && found="$d/${name%.rs}.rs"
        done
        if [ -z "$found" ]; then
            echo "no program named $name (with RYVEX_PANIC=$panic)" >&2
            exit 2
        fi
        programs="$programs $found"
    done
else
    programs=$(for d in $dirs; do ls "$d"/*.rs; done)
fi

# What a program writes on standard error, without what changes from one
# run or one backend to the next: the number of the thread in the message of
# a panic, and the frames of the backtrace a panic that aborts always prints.
errors() {
    sed -e 's/^\(thread .*\) ([0-9]*) panicked at /\1 panicked at /' \
        -e '/^ *[0-9][0-9]*: /d' -e '/^  *at /d' "$1"
}

pass=0
fail=0
table=""
for src in $programs; do
    name=$(basename "$src" .rs)
    dir="$work/$name"
    mkdir -p "$dir/llvm" "$dir/ryvex"

    # Unwinding needs the standard library: a `no_std` program aborts.
    how=$flags
    if grep -q '^#!\[no_std\]' "$src"; then
        how=$(echo "$flags" | sed 's/panic=unwind/panic=abort/')
    fi
    x86_flags=$(sed -n 's|^//@ x86_64: ||p' "$src")
    if [ -n "$x86_flags" ] && [ -z "$target" ] && [ "$(uname -m)" = x86_64 ]; then
        if ! grep -qw fma /proc/cpuinfo 2>/dev/null; then
            table="$table$(printf '%-16s %-5s %s' "$name" "SKIP" "this processor has no FMA")
"
            continue
        fi
        how="$how $x86_flags"
    fi
    if [ -f "${src%.rs}.c" ]; then
        if ! c_object "${src%.rs}.c" "$dir/c.o"; then
            table="$table$(printf '%-16s %-5s %s' "$name" "SKIP" "no clang compiles its C file for this target")
"
            continue
        fi
        how="$how -C link-arg=$dir/c.o"
    fi

    # Each build runs in its own directory so that intermediate files do not
    # collide.
    (cd "$dir/llvm" && $rustc $how "$src" -o prog) >"$dir/llvm.log" 2>&1
    llvm_built=$?
    (cd "$dir/ryvex" && $rustc -Zcodegen-backend="$backend" $how "$src" -o prog) >"$dir/ryvex.log" 2>&1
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
        $run "$dir/llvm/prog" >"$dir/llvm.out" 2>"$dir/llvm.raw"
        llvm_code=$?
        $run "$dir/ryvex/prog" >"$dir/ryvex.out" 2>"$dir/ryvex.raw"
        ryvex_code=$?
        errors "$dir/llvm.raw" >"$dir/llvm.err"
        errors "$dir/ryvex.raw" >"$dir/ryvex.err"
        if [ $llvm_code -ne $ryvex_code ]; then
            status="FAIL"
            detail="exit status $ryvex_code, expected $llvm_code"
        elif ! cmp -s "$dir/llvm.out" "$dir/ryvex.out"; then
            status="FAIL"
            detail="output differs"
            diff "$dir/llvm.out" "$dir/ryvex.out" | head -n 20 | sed 's/^/    /' >&2
        elif ! cmp -s "$dir/llvm.err" "$dir/ryvex.err"; then
            status="FAIL"
            detail="standard error differs"
            diff "$dir/llvm.err" "$dir/ryvex.err" | head -n 20 | sed 's/^/    /' >&2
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
