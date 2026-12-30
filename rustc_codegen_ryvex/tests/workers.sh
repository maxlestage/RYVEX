#!/bin/sh
# Has `ryvex worker` optimize and compile the crates of tests/programs and
# tests/unwind (src/cache.rs, `by_a_worker`), and checks that
#
#   1. the object of each is the one made without a worker, byte for byte,
#      and that the backend compiled no function itself;
#   2. a second build takes what the worker holds, and writes the same;
#   3. without its worker, a build does the work itself, without a word.
#
# Usage: tests/workers.sh RYVEX
# RYVEX is the command `ryvex`, built from the same sources as the backend.
# As tests/run.sh: RYVEX_BACKEND, RYVEX_OPT_LEVEL (default 0), RYVEX_TARGET.

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
ryvex=${1:?the path of ryvex}
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
flags="--edition 2024 -C opt-level=${RYVEX_OPT_LEVEL:-0} -C debuginfo=${RYVEX_DEBUGINFO:-0} --emit=obj -Zcodegen-backend=$backend"
[ -n "${RYVEX_TARGET:-}" ] && flags="$flags --target $RYVEX_TARGET"
unset RYVEX_WORKERS RYVEX_EXPLAIN RYVEX_CACHE RYVEX_WORKER_KEY 2>/dev/null

work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-workers-tests.XXXXXX") || exit 2
: >"$work/worker"
"$ryvex" worker --listen 127.0.0.1:0 2>"$work/worker" &
worker=$!
trap 'kill $worker 2>/dev/null; rm -rf "$work"' EXIT INT TERM
address=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
    address=$(sed -n 's/.*listening on \([^ ]*\) .*/\1/p' "$work/worker")
    [ -n "$address" ] && break
    sleep 1
done
if [ -z "$address" ]; then
    echo "the worker does not listen" >&2
    exit 2
fi

# compile PROGRAM OBJECT [VARIABLE...]: what rustc says is in $work/log.
compile() {
    src=$1
    out=$2
    shift 2
    panic=unwind
    grep -q '^#!\[no_std\]' "$src" && panic=abort
    env "$@" rustc "+$toolchain" $flags -C panic=$panic -o "$work/$out" "$src" >"$work/log" 2>&1
}

pass=0
fail=0
failed() {
    echo "FAIL  $1: $2"
    head -n 5 "$work/log"
    fail=$((fail + 1))
}
for src in "$here"/programs/*.rs "$here"/unwind/*.rs; do
    name=$(basename "$src" .rs)
    if ! compile "$src" here.o A=1; then
        echo "SKIP  $name: not built for this target"
        continue
    fi
    good=1
    for how in "compiled by $address" "$address held its object"; do
        if ! compile "$src" there.o RYVEX_WORKERS="$address" RYVEX_EXPLAIN=1 || ! grep -q "$how" "$work/log"; then
            failed "$name" "not \"$how\""
            good=0
        elif grep -q "functions compiled here" "$work/log" || ! cmp -s "$work/here.o" "$work/there.o"; then
            failed "$name" "another object, or functions that the worker did not compile"
            good=0
        fi
        [ $good = 1 ] || break
    done
    [ $good = 1 ] && pass=$((pass + 1))
    last=$src
done
kill $worker
wait $worker 2>/dev/null
compile "$last" here.o A=1
if compile "$last" there.o RYVEX_WORKERS="$address" && cmp -s "$work/here.o" "$work/there.o" && [ ! -s "$work/log" ]; then
    pass=$((pass + 1))
else
    failed "$(basename "$last")" "a build without its worker"
fi
echo "$pass passed, $fail failed"
[ "$fail" = 0 ] && [ "$pass" -gt 20 ]
