#!/bin/sh
# RYVEX compiled by RYVEX: Cargo builds the command `ryvex`, in the release
# profile of the repository, with this backend for each of its crates, and
# what comes out must write the same objects as another build of the same
# sources, for each C program of crates/ryvex-c/tests/c at -O0 and -O2.
#
# Usage: tests/itself.sh RYVEX
# RYVEX is that other build. As tests/run.sh: RYVEX_BACKEND.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
ryvex=${1:?the path of ryvex}
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-itself-tests.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM

cd "$root/.." || exit 2
RUSTFLAGS="-Zcodegen-backend=$backend" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$work/target" \
    cargo "+$toolchain" build --release --locked -p ryvex-cli >"$work/log" 2>&1 || {
    tail -n 40 "$work/log"
    exit 1
}
grep "RYVEX: unsupported" "$work/log" && exit 1

same=0
fail=0
for src in crates/ryvex-c/tests/c/*.c; do
    for level in 0 2; do
        "$ryvex" cc -O$level -c "$src" -o "$work/a.o" 2>"$work/a" || continue
        if "$work/target/release/ryvex" cc -O$level -c "$src" -o "$work/b.o" 2>"$work/b" &&
            cmp -s "$work/a.o" "$work/b.o" && cmp -s "$work/a" "$work/b"; then
            same=$((same + 1))
        else
            echo "FAIL  $src at -O$level"
            head -n 5 "$work/b"
            fail=$((fail + 1))
        fi
    done
done
echo "$same objects are the same, $fail are not"
[ "$fail" = 0 ] && [ "$same" -gt 100 ]
