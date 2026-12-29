#!/bin/sh
# A program of two crates built as Cargo does with `lto = "thin"` or `lto =
# true` in the profile: the crates it depends on are compiled with `-C
# linker-plugin-lto`, the program with `-C lto`. RYVEX optimizes each crate
# alone, says so, and links the program all the same.
#
# Usage: tests/lto.sh
# As tests/run.sh: RYVEX_BACKEND, RYVEX_OPT_LEVEL (default 0).

set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
backend=${RYVEX_BACKEND:-$root/target/debug/librustc_codegen_ryvex.so}
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$root/rust-toolchain.toml")
work=$(mktemp -d "${TMPDIR:-/tmp}/ryvex-lto-tests.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT INT TERM
cd "$work" || exit 2

cat >far.rs <<'EOF'
#[inline(never)]
pub fn words(text: &str) -> Vec<String> {
    text.split(' ').map(|w| w.to_uppercase()).collect()
}
EOF
cat >main.rs <<'EOF'
fn main() {
    println!("{}", far::words("one two three").join("-"));
}
EOF

fail=0
for lto in thin fat off; do
    flags="--edition 2024 -C opt-level=${RYVEX_OPT_LEVEL:-0} -Zcodegen-backend=$backend"
    for_far=""
    [ $lto = off ] || for_far="-C linker-plugin-lto"
    if rustc "+$toolchain" $flags $for_far --crate-type rlib far.rs >log 2>&1 &&
        rustc "+$toolchain" $flags -C lto=$lto --extern far=libfar.rlib main.rs -o prog >>log 2>&1 &&
        [ "$(./prog)" = ONE-TWO-THREE ] &&
        { [ $lto = off ] || grep -q "without effect" log; }; then
        echo "PASS  -C lto=$lto"
    else
        echo "FAIL  -C lto=$lto"
        head -n 20 log
        fail=1
    fi
    rm -f prog libfar.rlib
done
exit $fail
