#!/bin/sh
# Checks RYVEX Build Predictor and RYVEX Cache Intelligence in the backend
# (src/cache.rs): builds tests/cache/edits.rs with the store of a RYVEX_HOME
# of its own under RYVEX_CACHE=ttl=10m, and checks that
#
#   1. the second build of the same program reuses the machine code of every
#      function, and writes the same executable, byte for byte, as the first
#      and as a build without the cache;
#   2. after an edit of one function (`leaf`), only it and the functions it
#      can be inlined into (`middle`, `top`, `main`, the instances over
#      them) are compiled again: what RYVEX_EXPLAIN=all says of each
#      function, and the executable is the one a build without the cache
#      writes, and runs as the one of LLVM;
#   3. entries of the store damaged on the disk (a byte of each changed,
#      the bundle of the last build too) are not used: the functions are
#      compiled again, the executable is the same, and the next build
#      reuses everything again;
#   4. the default policy (ephemeral) keeps nothing.
#
# Usage: tests/cache.sh
# As tests/run.sh: RYVEX_BACKEND, RYVEX_OPT_LEVEL (default 0), RYVEX_TARGET
# (the executables are run under the emulator of its architecture).
# RYVEX_DEBUGINFO: the level of -C debuginfo (default 0).

set -u
export RUST_BACKTRACE=0

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
rustc="rustc +$toolchain"
level=${RYVEX_OPT_LEVEL:-0}
flags="--edition 2024 -C panic=abort -C opt-level=$level -C debuginfo=${RYVEX_DEBUGINFO:-0}"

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
            flags="$flags -C link-arg=--no-power10-stubs"
            ;;
        *)
            echo "RYVEX_TARGET: no way to build and run for $target here" >&2
            exit 2
            ;;
    esac
fi

if [ ! -f "$backend" ]; then
    echo "backend not found: $backend (run cargo build in rustc_codegen_ryvex first)" >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-cache-tests.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM
home=$work/home
cp "$here/cache/edits.rs" "$work/edits.rs"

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

# Builds edits.rs into $work/$1/prog with the backend; the other arguments
# are variables of the environment for rustc. Standard error in $work/$1.log.
build() {
    out=$1
    shift
    mkdir -p "$work/$out"
    (cd "$work/$out" && env RYVEX_HOME="$home" "$@" \
        $rustc -Zcodegen-backend="$backend" $flags --remap-path-prefix "$work/$out=/build" ../edits.rs -o prog) >"$work/$out.log" 2>&1
}

# The numbers of the line of what a build reused: "reused compiled".
counts() {
    sed -n 's/.*machine code: \([0-9]*\) functions\{0,1\} reused, \([0-9]*\) compiled.*/\1 \2/p' "$work/$1.log"
}

# The functions RYVEX_EXPLAIN=all says were compiled.
compiled() {
    sed -n 's/^  @\(.*\)  compiled: .*/\1/p' "$work/$1.log" | sort
}

same() {
    cmp -s "$work/$1/prog" "$work/$2/prog"
}

cache="RYVEX_CACHE=ttl=10m"

# 1. Twice the same program.
build first $cache RYVEX_EXPLAIN=all
s1=$?
build again $cache RYVEX_EXPLAIN=all
s2=$?
build clean RYVEX_CACHE=ephemeral
s3=$?
if [ $s1 -ne 0 ] || [ $s2 -ne 0 ] || [ $s3 -ne 0 ]; then
    cat "$work/first.log" "$work/again.log" "$work/clean.log" | head -n 40 >&2
    echo "a build failed" >&2
    exit 1
fi
set -- $(counts first)
[ "${1:-x}" = 0 ] && [ "${2:-0}" -gt 0 ]
check $? "the first build compiles every function (${2:-?})" "$work/first.log"
total=${2:-0}
set -- $(counts again)
[ "${1:-x}" = "$total" ] && [ "${2:-x}" = 0 ]
check $? "the second build reuses every function (${1:-?} of $total)" "$work/again.log"
grep -q "compile again: 0 of" "$work/again.log"
check $? "the predictor expected nothing to compile again" "$work/again.log"
same first again && same first clean
check $? "the executables are the same, byte for byte, with and without the cache"

# 2. One function edited.
sed 's/x.wrapping_mul(3) ^ (x >> 7)/x.wrapping_mul(5) ^ (x >> 3)/' "$here/cache/edits.rs" >"$work/edits.rs"
build edited $cache RYVEX_EXPLAIN=all
s1=$?
build edited-clean RYVEX_CACHE=ephemeral
s2=$?
(cd "$work" && mkdir -p llvm && cd llvm && $rustc $flags ../edits.rs -o prog) >"$work/llvm.log" 2>&1
s3=$?
[ $s1 -eq 0 ] && [ $s2 -eq 0 ] && [ $s3 -eq 0 ]
check $? "the edited program builds, with RYVEX (with and without the cache) and with LLVM" "$work/edited.log"
compiled edited >"$work/compiled.txt"
# Each one compiled is `leaf`, or `main`, or names `leaf`, `middle` or `top`
# (the instance of `Iterator::fold` over `middle`, say).
[ -s "$work/compiled.txt" ] && ! grep -v '^main$\|leaf\|middle\|top' "$work/compiled.txt" >/dev/null
check $? "only the edited function and those it can be inlined into are compiled: $(paste -sd, "$work/compiled.txt")" \
    "$work/edited.log"
# With -O1 and -O2 rustc inlines `leaf` into `middle` itself, and makes no
# function of it.
grep -q "@\(leaf\|middle\) .*its own code changed" "$work/edited.log"
check $? "the predictor says why the edited code is compiled again" "$work/edited.log"
set -- $(counts edited)
[ "${1:-0}" -gt 0 ] && [ "${1:-0}" -ge $((total - 6)) ]
check $? "the rest is reused (${1:-?} reused, ${2:-?} compiled)" "$work/edited.log"
same edited edited-clean && ! same edited first
check $? "the executable is the one a build without the cache writes"
$run "$work/edited/prog" >"$work/edited.out" 2>&1
r1=$?
$run "$work/llvm/prog" >"$work/llvm.out" 2>&1
r2=$?
[ $r1 -eq $r2 ] && cmp -s "$work/edited.out" "$work/llvm.out"
check $? "it runs as the program LLVM builds" "$work/edited.out"

# 3. Entries of the store damaged: a byte of the data of each entry of the
# optimizer and of the machine code changed; the bundle of the last build,
# which holds copies of them, removed.
damaged=0
for meta in "$home"/store/*/*/meta; do
    [ -f "$meta" ] || continue
    if grep -q '^label=bundle ' "$meta"; then
        rm -r "$(dirname "$meta")"
        continue
    fi
    grep -q '^label=\(code\|opt\) ' "$meta" || continue
    data=$(dirname "$meta")/data
    size=$(wc -c <"$data" | tr -d ' ')
    [ "$size" -gt 0 ] || continue
    at=$((size / 2))
    byte=$(od -An -tu1 -j "$at" -N1 "$data" | tr -d ' ')
    printf "\\$(printf '%03o' $((byte ^ 90)))" | dd of="$data" bs=1 seek="$at" count=1 conv=notrunc 2>/dev/null
    damaged=$((damaged + 1))
done
build repaired $cache RYVEX_EXPLAIN=1
s1=$?
set -- $(counts repaired)
[ $s1 -eq 0 ] && [ "$damaged" -gt 0 ] && [ "${1:-x}" = 0 ] && [ "${2:-0}" -gt 0 ]
check $? "the damaged entries ($damaged) are not used: ${2:-?} functions compiled again, none reused" \
    "$work/repaired.log"
same repaired edited-clean
check $? "the executable is still the one a build without the cache writes"
$run "$work/repaired/prog" >"$work/repaired.out" 2>&1
cmp -s "$work/repaired.out" "$work/llvm.out"
check $? "it runs as the program LLVM builds" "$work/repaired.out"
build after $cache RYVEX_EXPLAIN=1
set -- $(counts after)
[ "${2:-x}" = 0 ] && same after edited-clean
check $? "the next build reuses every function again (${1:-?})" "$work/after.log"

# 4. The default policy keeps nothing.
home=$work/home-default
build default env -u RYVEX_CACHE
s1=$?
entries=$(find "$home" -name meta 2>/dev/null | wc -l | tr -d ' ')
[ $s1 -eq 0 ] && [ "$entries" = 0 ] && same default edited-clean
check $? "without RYVEX_CACHE nothing is kept, and the executable is the same"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ $fail -eq 0 ]
