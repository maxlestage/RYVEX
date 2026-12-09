#!/bin/sh
# Checks the calling conventions across the two backends: the library crate
# tests/abi/abi_lib.rs (functions with the C and the Rust conventions that
# take and return structures of many sizes, alignments and classes, floats,
# 128-bit integers, in every register position and on the stack, and that
# call back functions of the program) and the program tests/abi/abi_main.rs
# that calls it are each built with LLVM and with RYVEX, in the four
# combinations; the four programs must print the same.
#
# Usage: tests/abi.sh
# RYVEX_BACKEND, RYVEX_OPT_LEVEL and RYVEX_TARGET as for tests/run.sh.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
rustc="rustc +$toolchain"
# The functions wrap on purpose: no overflow checks at any level.
flags="--edition 2024 -C panic=abort -C overflow-checks=off -C opt-level=${RYVEX_OPT_LEVEL:-0}"

run=""
target=${RYVEX_TARGET:-}
if [ -n "$target" ]; then
    flags="$flags --target $target -C linker=rust-lld"
    case $target in
        aarch64-*-linux-musl) run="qemu-aarch64" ;;
        riscv64*-linux-musl)
            run="qemu-riscv64"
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

work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-abi.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM

backend_flag() {
    case $1 in
        ryvex) echo "-Zcodegen-backend=$backend" ;;
    esac
}

pass=0
fail=0
printf '%-8s %-8s %-5s %s\n' "library" "program" "result" "details"
printf '%s\n' "----------------------------------------------------------------"
for lib in llvm ryvex; do
    for main in llvm ryvex; do
        dir="$work/$lib-$main"
        mkdir -p "$dir"
        status="PASS"
        detail=""
        if ! (cd "$dir" && $rustc $flags $(backend_flag $lib) --crate-type rlib --crate-name abi_lib \
            "$here/abi/abi_lib.rs" -o libabi_lib.rlib) >"$dir/lib.log" 2>&1; then
            status="FAIL"
            detail="the library does not build"
            sed 's/^/    /' "$dir/lib.log" | head -n 20 >&2
        elif ! (cd "$dir" && $rustc $flags $(backend_flag $main) --extern abi_lib=libabi_lib.rlib \
            "$here/abi/abi_main.rs" -o prog) >"$dir/main.log" 2>&1; then
            status="FAIL"
            detail="the program does not build"
            sed 's/^/    /' "$dir/main.log" | head -n 20 >&2
        else
            $run "$dir/prog" >"$dir/out" 2>/dev/null
            code=$?
            # The first combination, all LLVM, is the reference.
            [ -f "$work/expected" ] || cp "$dir/out" "$work/expected"
            if [ $code -ne 0 ]; then
                status="FAIL"
                detail="exit status $code"
            elif ! cmp -s "$work/expected" "$dir/out"; then
                status="FAIL"
                detail="output differs"
                diff "$work/expected" "$dir/out" | head -n 20 | sed 's/^/    /' >&2
            else
                detail="$(wc -l <"$dir/out" | tr -d ' ') lines of output"
            fi
            if grep -q "^warning: RYVEX" "$dir/lib.log" "$dir/main.log"; then
                detail="$detail (with RYVEX warnings)"
            fi
        fi
        case $status in
            PASS) pass=$((pass + 1)) ;;
            *) fail=$((fail + 1)) ;;
        esac
        printf '%-8s %-8s %-5s %s\n' "$lib" "$main" "$status" "$detail"
    done
done

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ $fail -eq 0 ]
