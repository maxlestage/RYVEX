#!/bin/sh
# Compares RYVEX with LLVM on the programs of this directory: the time to
# compile, the time to run (median of RUNS, 3 by default) and the size of the
# executable, at -C opt-level=0 and 2. The outputs must be the same, or the
# program is reported as wrong.
#
# Usage: bench/run.sh [program ...]
# The backend must be built in release (`cargo build --release` in this
# directory); RYVEX_BACKEND points at another build. RYVEX_TARGET builds for
# aarch64-unknown-linux-musl or riscv64gc-unknown-linux-musl and runs under
# qemu-aarch64 or qemu-riscv64, as tests/run.sh does: the times are then
# those of the emulator, which only compare RYVEX with LLVM roughly.

set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
backend=${RYVEX_BACKEND:-$root/target/release/librustc_codegen_ryvex.so}
runs=${RUNS:-3}
[ -f "$backend" ] || { echo "backend not found: $backend" >&2; exit 2; }

emulator=""
target_flags=""
case ${RYVEX_TARGET:-} in
    "") ;;
    aarch64-*-linux-musl)
        emulator="qemu-aarch64"
        target_flags="--target $RYVEX_TARGET -C linker=rust-lld"
        ;;
    riscv64*-linux-musl)
        emulator="qemu-riscv64"
        target_flags="--target $RYVEX_TARGET -C linker=rust-lld -C target-feature=+crt-static"
        ;;
    *) echo "RYVEX_TARGET: no way to build and run for $RYVEX_TARGET here" >&2; exit 2 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-bench.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM

now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }

if [ $# -gt 0 ]; then programs=$*; else programs=$(cd "$here" && ls *.rs | sed 's/\.rs$//'); fi

printf '%-8s %-10s %10s %10s %10s  %s\n' program build "compile ms" "run ms" "size KiB" ""
for p in $programs; do
    ref=""
    for build in llvm-O0 ryvex-O0 llvm-O2 ryvex-O2; do
        case $build in
            llvm-*) backend_flag="" ;;
            ryvex-*) backend_flag="-Zcodegen-backend=$backend" ;;
        esac
        level=${build#*-O}
        dir="$work/$p-$build" && mkdir -p "$dir"
        t0=$(now)
        if ! (cd "$dir" && rustc "+$toolchain" --edition 2024 -C panic=abort -C opt-level="$level" \
            $target_flags $backend_flag "$here/$p.rs" -o prog) >"$dir/build.log" 2>&1; then
            printf '%-8s %-10s  build failed\n' "$p" "$build"
            continue
        fi
        t1=$(now)
        times=""
        for _ in $(seq "$runs"); do
            r0=$(now)
            $emulator "$dir/prog" >"$dir/out"
            r1=$(now)
            times="$times $(ms "$r0" "$r1")"
        done
        run=$(echo $times | tr ' ' '\n' | sort -n | sed -n "$(((runs + 1) / 2))p")
        out=$(cat "$dir/out")
        [ -z "$ref" ] && ref=$out
        note=""
        [ "$out" = "$ref" ] || note="WRONG OUTPUT"
        printf '%-8s %-10s %10s %10s %10s  %s\n' "$p" "$build" "$(ms "$t0" "$t1")" "$run" \
            $(($(stat -c%s "$dir/prog") / 1024)) "$note"
    done
done
