//! Loops that the optimizer computes on vectors (`ryvex_opt::vectorize`),
//! run: C programs made of loops drawn at random (element by element, with
//! reductions, conversions and conditions, over counters and pointers of
//! every kind) give the same results at `-O0`, at `-O2` and built by the C
//! compiler of the machine, for
//!
//! - every number of turns from 0 to 40 and some above;
//! - the elements written 20 before to 20 after those read;
//! - loops that go up or down, elements read from the other end;
//! - arrays of which a turn reads or writes two elements, or one of two;
//! - arrays whose first element read or written is the first of a page, and
//!   the last one the last of a page, the pages around not being accessible.
//!
//! Others search: they leave on what they read, at every turn from the first
//! to the 40th. There the last element that the loop reads is the last of a
//! page, whatever the greatest number of turns it is given.
//!
//! The programs run on this machine and, under QEMU, on AArch64, when its
//! C library is under `/usr` or `$RYVEX_CROSS_ROOT/usr`.
//! `RYVEX_VECTOR_LOOPS` says how many programs (4 by default),
//! `RYVEX_VECTOR_SEED` the first seed, `RYVEX_VECTOR_CC` the compiler to
//! compare with (`clang`, else `cc`), `RYVEX_VECTOR_KEEP` a directory
//! where the programs are left.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Numbers drawn one after the other from a seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as u32
    }

    fn one_in(&mut self, n: u32) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u32) as usize]
    }
}

/// A type of elements: its name, its bytes, whether it is a float.
type Ty = (&'static str, u32, bool);

const INTS: [Ty; 8] = [
    ("u8", 1, false),
    ("i8", 1, false),
    ("u16", 2, false),
    ("i16", 2, false),
    ("u32", 4, false),
    ("i32", 4, false),
    ("u64", 8, false),
    ("i64", 8, false),
];
const FLOATS: [Ty; 2] = [("float", 4, true), ("double", 8, true)];

/// The programs' own functions and what runs the loops: `N` the number of
/// loops, in `tests`.
const HEAD: &str = r#"
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
typedef uint8_t u8; typedef int8_t i8; typedef uint16_t u16; typedef int16_t i16;
typedef uint32_t u32; typedef int32_t i32; typedef uint64_t u64; typedef int64_t i64;
#define PAGE 65536
#define ROOM 2048

static u64 state;
static u64 draw(void) {
    state = state * 6364136223846793005u + 1442695040888963407u;
    return state ^ state >> 29;
}
/* The elements: bytes, or floats a program has reasons to meet. */
static const float FLOATS[16] = { 0.0f, -0.0f, 1.0f, -1.0f, 0.5f, 3.25f, -7.75f, 1e10f, -1e-10f, 16777216.0f,
    1e38f, -1e38f, 1e-40f, 100.0f, -2.0f, 0.1f };
static void fill(void *p, int size, int floats, int n) {
    for (int i = 0; i < n; i++) {
        u64 x = draw();
        if (floats) {
            float v = FLOATS[x >> 40 & 15];
            double w = x >> 50 & 1 ? v : v * 1.5;
            if (size == 4) memcpy((char *)p + 4 * i, &v, 4); else memcpy((char *)p + 8 * i, &w, 8);
        } else {
            /* Small numbers and numbers close to each other too. */
            if (x >> 60 < 4) x = (x >> 32 & 3) - 1;
            memcpy((char *)p + size * i, &x, size);
        }
    }
}
static u64 hash;
static void see(u64 x) { hash = (hash ^ x) * 0x100000001b3u; hash ^= hash >> 31; }
/* A NaN is a NaN, whichever. */
static void look(const void *p, int size, int floats, int n) {
    for (int i = 0; i < n; i++) {
        u64 x = 0;
        memcpy(&x, (const char *)p + size * i, size);
        if (floats && size == 4 && (x & 0x7fffffff) > 0x7f800000) x = 1;
        if (floats && size == 8 && (x << 1) > (u64)0x7ff << 53) x = 1;
        see(x);
    }
}

struct test {
    u64 (*run)(void *, const void *, void *, long, long);
    /* The bytes of the elements of each array, and whether they are floats. */
    int ds, as, bs, df, af, bf;
    /* The least number of turns, whether `d` and `a` may be the same
       memory, and whether the elements before and after are read. */
    int least, same, around;
    /* The elements of each array that a turn passes over, and those that no
       turn touches at its start and at its end. */
    struct { int each, before, after; } d, a, b;
};
/* A loop that leaves early gives 8 times the turns it ended, and a number
   that is not 0 when it did not go through them all. */
struct search {
    u64 (*run)(const void *, const void *, long, long);
    int as, bs, af, bf, least;
    /* How many elements after that of the turn are read, and whether that
       of `b` is not when the first test leaves. */
    int more, late;
};
"#;

const TAIL: &str = r#"
static char *pages(void) {
    char *p = mmap(0, 3 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || mprotect(p + PAGE, PAGE, PROT_READ | PROT_WRITE)) { puts("no pages"); return 0; }
    return p + PAGE;
}

static char *pa, *pb;
static const long more[] = { 47, 48, 49, 63, 64, 65, 66, 100 };

/* A number of a type, near `x`. */
static void put(void *p, int size, int floats, long x) {
    float f = x; double d = x;
    memcpy(p, floats ? size == 4 ? (void *)&f : (void *)&d : (void *)&x, size);
}

static void look_for(const struct search *x) {
    static _Alignas(64) char ra[4096], rb[4096];
    static const long bases[] = { 7, 0, 97, 200, -2 };
    /* More turns than any array has elements. */
    static const long most[] = { 1000, 65536, 0x7fffffff, 0xffffffff, 1L << 40, 0x7fffffffffffffff, -1 };
    int calls = 0;
    for (int m = 0; m < 5 * 49; m++) {
        long n = m % 49 < 41 ? m % 49 : more[m % 49 - 41], base = bases[m / 49];
        if (n < x->least) continue;
        for (int hits = 0; hits < 8; hits++) {
            long ks[] = { base, base + 1, 7, 0, 1000 }, k = ks[calls % 5];
            char *a = ra + 64, *b = rb + 64;
            for (int i = -8; i < 120; i++) put(a + i * x->as, x->as, x->af, base), put(b + i * x->bs, x->bs, x->bf, base);
            for (int i = draw() % 3; i >= 0; i--) {
                u64 at = draw() % 50, what = draw();
                long v = what & 1 ? k : what & 2 ? base + 1 : what & 4 ? base - 1 : (long)draw();
                if (what & 8) put(a + at * x->as, x->as, x->af, v); else put(b + at * x->bs, x->bs, x->bf, v);
            }
            u64 r = x->run(a, b, n, k);
            see(r);
            /* The elements read, and no other: at the end of a page, then
               at the start of one. */
            long read = (r >> 3) + (r & 7 ? 1 : 0) + x->more;
            char *ea = pa + PAGE - read * x->as, *eb = pb + PAGE - read * x->bs;
            memcpy(ea, a, read * x->as), memcpy(eb, b, read * x->bs);
            if (x->run(ea, eb, n, k) != r) see(1);
            if (r & 7) see(x->run(ea, eb, most[calls % 7], k));
            /* What the last turn does not read of `b` is after the page. */
            if (x->late && (r & 7) == 1) {
                char *la = pa + PAGE - (read + 15) * x->as, *lb = pb + PAGE - (read - 1) * x->bs;
                memcpy(la, a, read * x->as), memcpy(lb, b, (read - 1) * x->bs);
                if (x->run(la, lb, n, k) != r) see(3);
            }
            u64 by = draw();
            char *sa = pa + by % 17 * x->as, *sb = pb + (by & 1024 ? by % 17 * x->as / x->bs : (by >> 20) % 17) * x->bs;
            memcpy(sa, a, read * x->as), memcpy(sb, b, read * x->bs);
            if (x->run(sa, sb, n, k) != r) see(2);
            calls++;
        }
    }
}

int main(void) {
    static _Alignas(64) char room[ROOM + 64], other[2 * ROOM];
    char *pd = pages();
    pa = pages(), pb = pages();
    if (!pd || !pa || !pb) return 1;
    static const long ks[] = { 0, 1, -1, 3, 100, 255, -128, 40000, 0x7fffffff, 0x123456789 };
    for (int t = 0; t < N; t++) {
        const struct test *x = &tests[t];
        hash = 14695981039346656037u;
        state = t + 1;
        int calls = 0;
        /* The elements written before or after those read. */
        for (int off = -20; off <= 20; off++)
            for (long n = x->least; n <= 40; n++) {
                char *a = room + 32 * 8, *d = x->same ? a + off * x->ds : other + 64 * 8;
                char *b = x->same && calls % 3 == 0 ? a + (off + 7) * x->bs : other + 64 * 8;
                if (!x->same && calls % 3 == 0) b = d + 60 * 8;
                if (x->bf != x->af || x->bs != x->as || !x->same) b = other + 260 * 8;
                fill(room, x->as, x->af, ROOM / x->as);
                if (!x->same) fill(d - 32, x->ds, x->df, 32 / x->ds + 96);
                if (b >= other && b < other + sizeof other) fill(b - 32, x->bs, x->bf, 32 / x->bs + 96);
                see(x->run(d, a, b, n, ks[calls++ % 10]));
                look(room, x->as, x->af, ROOM / x->as);
                look(b, x->bs, x->bf, 96);
                if (!x->same) look(d, x->ds, x->df, 96);
            }
        /* The ends of the pages. */
        for (int i = 0; !x->around && i < 41 + 8; i++)
            for (int end = 0; end < 8; end++) {
                long n = i < 41 ? i : more[i - 41];
                if (n < x->least) continue;
#define AT(v, size, end) (end ? p##v + PAGE - (n * x->v.each - x->v.after) * size : p##v - x->v.before * size)
#define ALL(f, v, size, floats) f(v + x->v.before * size, size, floats, n * x->v.each - x->v.after - x->v.before)
                char *d = AT(d, x->ds, end & 1), *a = AT(a, x->as, end & 2), *b = AT(b, x->bs, end & 4);
                ALL(fill, d, x->ds, x->df);
                ALL(fill, a, x->as, x->af);
                ALL(fill, b, x->bs, x->bf);
                see(x->run(d, a, b, n, ks[calls++ % 10]));
                ALL(look, d, x->ds, x->df);
                ALL(look, b, x->bs, x->bf);
            }
        printf("%d %016llx\n", t, (unsigned long long)hash);
    }
    for (int t = 0; t < M; t++) {
        hash = 14695981039346656037u;
        state = t + 1;
        look_for(&searches[t]);
        printf("s%d %016llx\n", t, (unsigned long long)hash);
    }
    return 0;
}
"#;

/// Draws the loops of a program.
struct Gen {
    rng: Rng,
    /// The types of the elements of `d`, `a` and `b`.
    d: Ty,
    a: Ty,
    b: Ty,
    /// Whether an element beside the turn's is read.
    around: bool,
    /// Whether the elements are written by index, not by pointers.
    index: bool,
    /// Whether the counter is that of the elements passed over by two.
    by_two: bool,
    /// The arrays `d`, `a` and `b`, of which a turn passes over two elements,
    /// and which of the two are touched.
    two: [Option<[bool; 2]>; 3],
}

const NAMES: [char; 3] = ['d', 'a', 'b'];

impl Gen {
    fn element(&mut self, name: char) -> String {
        let array = NAMES.iter().position(|&n| n == name).expect("an array");
        if self.two[array].is_some() {
            let high = self.rng.one_in(2);
            return self.one_of_two(array, high);
        }
        if !self.index {
            return format!("*{name}");
        }
        // From the other end, where the loop does not change `n`.
        if self.rng.one_in(8) {
            return format!("{name}[n - 1 - (long)i]");
        }
        if self.around && self.rng.one_in(3) {
            let k = self.rng.below(5) as i32 - 2;
            return format!("{name}[(long)i + {k}]");
        }
        format!("{name}[i]")
    }

    /// One of the two elements of the turn.
    fn one_of_two(&mut self, array: usize, high: bool) -> String {
        let name = NAMES[array];
        self.two[array].as_mut().expect("two elements")[high as usize] = true;
        let k = high as i32;
        if !self.index {
            return format!("{name}[{k}]");
        }
        if self.by_two {
            return format!("{name}[i + {k}]");
        }
        if self.rng.one_in(8) {
            return format!("{name}[2 * (n - 1 - (long)i) + {k}]");
        }
        if self.around && self.rng.one_in(3) {
            let k = self.rng.below(5) as i32 - 2;
            return format!("{name}[2 * (long)i + {k}]");
        }
        // Computed in the type of the counter, or not.
        if self.rng.one_in(3) { format!("{name}[2 * (long)i + {k}]") } else { format!("{name}[2 * i + {k}]") }
    }

    /// How a turn writes an array: both elements of two most of the time.
    fn write(&mut self, body: &mut String, array: usize, x: String) {
        let name = NAMES[array];
        if self.two[array].is_none() || self.rng.one_in(10) {
            let to = self.element(name);
            let _ = writeln!(body, "        {to} = {x};");
            return;
        }
        let t = [self.d, self.a, self.b][array];
        let high = self.rng.one_in(3);
        let to = self.one_of_two(array, high);
        let _ = writeln!(body, "        {to} = {x};");
        let (to, y) = (self.one_of_two(array, !high), self.value(t));
        let _ = writeln!(body, "        {to} = {y};");
    }

    /// A number of the loop.
    fn leaf(&mut self, float: bool) -> String {
        let to = |x: String| if float { format!("(float){x}") } else { x };
        match self.rng.below(9) {
            0..=3 if !self.a.2 => to(self.element('a')),
            4 | 5 if !self.b.2 => to(self.element('b')),
            0..=3 => self.element('a'),
            4 | 5 => self.element('b'),
            6 => if float { "kf" } else { "k" }.into(),
            7 if self.index && !float => "(u32)i".into(),
            _ if float => self.rng.pick(&["1.5f", "-0.0f", "3.0f", "0.1f"]).into(),
            _ => self.rng.pick(&["1", "7", "255", "-1", "0", "0x5a5a", "128", "65535"]).into(),
        }
    }

    fn int(&mut self, depth: u32) -> String {
        if depth == 0 || self.rng.one_in(6) {
            let x = self.leaf(false);
            let float = x.starts_with("*a") && self.a.2
                || x.starts_with("a[") && self.a.2
                || (x.starts_with("*b") || x.starts_with("b[")) && self.b.2;
            return if float { format!("({x} > 1.0f)") } else { x };
        }
        let (x, y) = (self.int(depth - 1), self.int(depth - 1));
        match self.rng.below(20) {
            0..=2 => format!("({x} + {y})"),
            // What codecs do: a difference that stops at 0, one without its
            // sign, a mean.
            16 => format!("({x} {} {y} ? {x} - {y} : 0)", self.rng.pick(&[">", ">="])),
            17 => format!("({x} < {y} ? 0 : {x} - {y})"),
            18 => format!("({x} > {y} ? {x} - {y} : {y} - {x})"),
            19 => format!("(({x} + {y} + {}) >> 1)", self.rng.below(2)),
            3 | 4 => format!("({x} - {y})"),
            5 => format!("({x} * {y})"),
            6 => format!("({x} & {y})"),
            7 => format!("({x} | {y})"),
            8 => format!("({x} ^ {y})"),
            9 => format!("((u32)({x}) << {})", self.rng.below(32)),
            10 => format!("(({})({x}) >> {})", self.rng.pick(&["u32", "i32"]), self.rng.below(32)),
            11 => format!("({}({x}))", self.rng.pick(&["-", "~", "!"])),
            12 | 13 => format!("({})({x})", INTS[self.rng.below(8) as usize].0),
            _ => {
                let c = self.condition(depth - 1);
                format!("({c} ? {x} : {y})")
            }
        }
    }

    fn float(&mut self, depth: u32) -> String {
        if depth == 0 || self.rng.one_in(6) {
            return self.leaf(true);
        }
        let (x, y) = (self.float(depth - 1), self.float(depth - 1));
        match self.rng.below(10) {
            0..=2 => format!("({x} + {y})"),
            3 => format!("({x} - {y})"),
            4 | 5 => format!("({x} * {y})"),
            6 => format!("({x} / {y})"),
            7 => format!("(-({x}))"),
            _ => {
                let c = self.condition(depth - 1);
                format!("({c} ? {x} : {y})")
            }
        }
    }

    fn condition(&mut self, depth: u32) -> String {
        let float = self.a.2 && self.rng.one_in(2);
        let (x, y) = if float { (self.float(depth), self.float(depth)) } else { (self.int(depth), self.int(depth)) };
        let op = self.rng.pick(&["<", "<=", ">", ">=", "==", "!="]);
        let c = format!("({x} {op} {y})");
        if self.rng.one_in(5) {
            let more = self.condition(0);
            return format!("({c} {} {more})", self.rng.pick(&["&&", "||", "&", "|"]));
        }
        c
    }

    fn value(&mut self, t: Ty) -> String {
        let depth = 1 + self.rng.below(3);
        if t.2 { self.float(depth) } else { format!("({})({})", t.0, self.int(depth)) }
    }

    /// The function `f{n}`, and its line in `tests`.
    fn function(&mut self, n: usize) -> (String, String) {
        let any = |r: &mut Rng| if r.one_in(4) { r.pick(&FLOATS) } else { r.pick(&INTS) };
        self.d = any(&mut self.rng);
        // Mostly elements of one size.
        self.a = if self.rng.one_in(3) { any(&mut self.rng) } else { self.d };
        self.b = if self.rng.one_in(3) { any(&mut self.rng) } else { self.a };
        let style = self.rng.below(20);
        self.index = !(4..=6).contains(&style) && !(15..=16).contains(&style);
        self.by_two = style > 16;
        self.around = self.index && !self.by_two && self.rng.one_in(5);
        let two = self.by_two || self.rng.one_in(2);
        self.two = std::array::from_fn(|_| (self.by_two || two && self.rng.one_in(2)).then_some([false; 2]));
        let (d, a, b) = (self.d, self.a, self.b);
        let mut body = String::new();
        let mut before = String::new();
        let mut after = String::from("0");
        let reduction = self.rng.one_in(3);
        if reduction {
            for s in 0..1 + self.rng.below(2) {
                let t = self.rng.pick(&INTS);
                let k = self.rng.pick(&["0", "k", "1"]);
                let _ = writeln!(before, "    {} s{s} = {k};", t.0);
                // Often a number of the arrays or a product of two, in lanes
                // narrower than the sum.
                let x = match self.rng.below(8) {
                    0 if !a.2 => format!("({})({})", t.0, self.element('a')),
                    1 if !a.2 && !b.2 => format!("({})({} * {})", t.0, self.element('a'), self.element('b')),
                    2 if !a.2 => format!("({})({} * k)", t.0, self.element('a')),
                    3 if !a.2 => {
                        let (x, y) = (self.element('a'), if b.2 { "k".into() } else { self.element('b') });
                        format!("({0})({x} < {y} ? {y} - {x} : {x} - {y})", t.0)
                    }
                    _ => self.value(t),
                };
                let _ = match self.rng.below(8) {
                    0 | 1 => writeln!(body, "        s{s} += {x};"),
                    2 => writeln!(body, "        s{s} -= {x};"),
                    3 => writeln!(body, "        s{s} {} {x};", self.rng.pick(&["&=", "|=", "^="])),
                    4 => writeln!(body, "        {{ {} x = {x}; if (x > s{s}) s{s} = x; }}", t.0),
                    5 => writeln!(body, "        {{ {} x = {x}; s{s} = s{s} <= x ? s{s} : x; }}", t.0),
                    6 => {
                        let c = self.condition(1);
                        writeln!(body, "        if ({c}) s{s} += {x};")
                    }
                    // None the vectors compute: its order counts.
                    _ => writeln!(body, "        s{s} = s{s} * 31 + {x};"),
                };
                let _ = write!(after, " * 31 + (u64)s{s}");
            }
        }
        if !reduction || self.rng.one_in(3) {
            if self.rng.one_in(5) {
                let (c, x, y) = (self.condition(1), self.value(d), self.value(d));
                let _ = writeln!(body, "        {} x = {x};\n        if ({c}) x = {y};", d.0);
                self.write(&mut body, 0, "x".into());
            } else {
                let x = self.value(d);
                self.write(&mut body, 0, x);
            }
            if self.rng.one_in(4) {
                let array = self.rng.pick(&[2, 0]);
                let x = self.value(if array == 2 { b } else { d });
                self.write(&mut body, array, x);
            }
        }
        let mut least = 0;
        let each = self.two.map(|t| 1 + t.is_some() as u32);
        let [de, ae, be] = each;
        let step = |sign: &str, end: &str| format!("d {sign}= {de}{end} a {sign}= {ae}{end} b {sign}= {be}");
        let head = match style {
            0 => "for (int i = 0; i < (int)n; i++)".into(),
            1 => "for (u32 i = 0; i < (u32)n; i++)".into(),
            2 => "for (size_t i = 0; i != (size_t)n; i++)".into(),
            3 => format!("for ({0} i = 0; i < ({0})n; i++)", self.rng.pick(&["u16", "u8", "i16", "i8", "u64"])),
            4 => "while (n--)".into(),
            5 => format!("for (; d != end; {})", step("+", ",")),
            6 => format!("for (; d < end; {})", step("+", ",")),
            7 => {
                least = 1;
                before += "    long i = 0;\n";
                "do".into()
            }
            8 => {
                before += "    long i;\n";
                after += " * 7 + i";
                "for (i = 0; i < n; i++)".into()
            }
            9 => {
                before += "    i32 i = 0, m = n;\n";
                "for (; m > 0; m--, i++)".into()
            }
            10 => "for (long i = 0; i <= n - 1; i++)".into(),
            // From the last to the first.
            12 => "for (long i = n - 1; i >= 0; i--)".into(),
            13 => format!("for ({} i = n; i-- > 0;)", self.rng.pick(&["i32", "u32", "size_t", "i16"])),
            14 => "for (int i = (int)n - 1; i != -1; i--)".into(),
            15 => {
                let _ = writeln!(before, "    d += {de} * n; a += {ae} * n; b += {be} * n;");
                "for (u32 m = n; m; m--)".into()
            }
            16 => {
                least = 1;
                let _ = writeln!(before, "    d += {de} * n; a += {ae} * n; b += {be} * n; u32 m = n;");
                "do".into()
            }
            // Two elements at a time, the last of which may be past the end.
            17 => format!("for ({0} i = 0; i < 2 * ({0})n; i += 2)", self.rng.pick(&["int", "u32", "size_t", "long"])),
            18 => format!("for ({0} i = 0; i < 2 * ({0})n - 1; i += 2)", self.rng.pick(&["int", "long", "i16"])),
            19 => format!("for ({0} i = 2 * ({0})n - 2; i >= 0; i -= 2)", self.rng.pick(&["int", "long"])),
            _ => "for (long i = 0; i < n; i++)".into(),
        };
        if style == 5 || style == 6 {
            let _ = writeln!(before, "    {} *end = d + {de} * n;", d.0);
        }
        if style == 4 {
            let _ = writeln!(body, "        {};", step("+", ";"));
        }
        if style == 15 || style == 16 {
            body = format!("        {};\n{body}", step("-", ";"));
        }
        let tail = match style {
            7 => " while (++i < n);",
            16 => " while (--m);",
            _ => "",
        };
        let k = self.rng.pick(&["u8", "i16", "i32", "u32", "i64"]);
        let text = format!(
            "u64 f{n}(void *d_, const void *a_, void *b_, long n, long k_) {{\n    {} *d = d_; const {} *a = a_; {} *b = b_;\n    {k} k = k_; float kf = k;\n{before}    {head} {{\n{body}    }}{tail}\n    return {after};\n}}\n\n",
            d.0, a.0, b.0
        );
        // Not two types for the same memory.
        let same = (d == a) as u32;
        let touched = self.two.map(|t| match t {
            // An array of which nothing is touched too.
            Some([low, high]) => format!("{{ 2, {}, {} }}", !low as u32, !high as u32),
            None => "{ 1, 0, 0 }".into(),
        });
        let entry = format!(
            "    {{ f{n}, {}, {}, {}, {}, {}, {}, {least}, {same}, {}, {} }},\n",
            d.1,
            a.1,
            b.1,
            d.2 as u32,
            a.2 as u32,
            b.2 as u32,
            self.around as u32,
            touched.join(", ")
        );
        (text, entry)
    }

    /// The function `s{n}`, which leaves on what it reads, and its line in
    /// `searches`.
    fn search(&mut self, n: usize) -> (String, String) {
        let r = &mut self.rng;
        let any = |r: &mut Rng| match r.below(8) {
            0 => r.pick(&FLOATS),
            1..=3 => r.pick(&INTS[..2]),
            4..=6 => r.pick(&INTS[2..6]),
            _ => r.pick(&INTS),
        };
        let a = any(r);
        let b = if r.one_in(8) { any(r) } else { a };
        let style = r.below(10);
        let pointers = matches!(style, 3..=6);
        let (mut x, mut y) = if pointers { ("*p", "*q") } else { ("a[i]", "b[i]") };
        let mut body = String::new();
        let mut more = 0;
        // Both read before the first test, or each where it is.
        if style != 2 && style != 4 && r.one_in(2) {
            let _ = writeln!(body, "        {} x = {x};", a.0);
            x = "x";
            if r.one_in(2) {
                let _ = writeln!(body, "        {} y = {y};", b.0);
                y = "y";
            }
        } else if !pointers && r.one_in(12) {
            (y, more) = ("a[i + 1]", 1);
        }
        let test = |r: &mut Rng| {
            let left = match r.below(8) {
                0 if !a.2 => format!("({x} & {})", r.pick(&["7", "0xf0", "128"])),
                1 if !a.2 => format!("({x} + 1)"),
                2 if !a.2 => format!("({})({x} - {})", r.pick(&["u8", "u32", "i16"]), r.pick(&["'0'", "k", "1"])),
                _ => x.to_string(),
            };
            let right = match r.below(8) {
                0..=3 => y.to_string(),
                4 | 5 => format!("({})k", a.0),
                6 => "k".into(),
                _ => r.pick(&["0", "7", "10", "97", "128"]).into(),
            };
            format!("{left} {} {right}", r.pick(&["==", "==", "!=", "!=", "!=", "<", ">="]))
        };
        let tests = |r: &mut Rng| {
            let c = test(r);
            match r.below(6) {
                0 => format!("{c} || {}", test(r)),
                1 => format!("{c} && {}", test(r)),
                _ => c,
            }
        };
        let many = 1 + r.one_in(3) as u32;
        let turn = if pointers { "(u64)(p - a)" } else { "(u64)i" };
        let conditions: Vec<String> = (0..many).map(|_| tests(r)).collect();
        for (i, c) in conditions.iter().enumerate() {
            if style == 5 {
                let _ = writeln!(body, "        if ({c}) return (u64)(p - a) * 8 + {};", i + 1);
            } else if r.one_in(2) {
                let _ = writeln!(body, "        if ({c}) return {turn} * 8 + {};", i + 1);
            } else {
                let _ = writeln!(body, "        if ({c}) {{ out = {}; break; }}", i + 1);
            }
        }
        if r.one_in(12) {
            let _ = writeln!(body, "        out ^= {x} == 3 ? 8 : 0;");
        }
        let mut least = 0;
        let t = r.pick(&["int", "u32", "size_t", "long", "u16", "u8", "i16"]);
        let (head, step, tail) = match style {
            // The way out in the condition of the loop.
            2 => {
                let all: Vec<String> = conditions.iter().map(|c| format!("!({c})")).collect();
                body = "        i++;\n".into();
                (format!("while (i < n && {})", all.join(" && ")), "", "\n    out = i < n;")
            }
            4 => {
                body = "        p++, q++;\n".into();
                (format!("while (p != e && !({}))", conditions[0]), "", "\n    out = p != e;")
            }
            3 => ("for (; p < e; p++, q++)".into(), "", ""),
            5 => ("while (n--)".into(), "        p++, q++;\n", ""),
            6 => ("for (; n > 0; n--, p++, q++)".into(), "", ""),
            7 => {
                least = 1;
                ("do".into(), "", " while (++i < n);")
            }
            _ => (format!("for (i = 0; ({t})i < ({t})n; i++)"), "", ""),
        };
        let late = !matches!(style, 2 | 4) && more == 0 && y != "y" && !conditions[0].contains(y);
        let text = format!(
            "u64 s{n}(const void *a_, const void *b_, long n, long k_) {{
    const {0} *a = a_, *p = a, *e = a + (n & 0xffffffffff); const {1} *b = b_, *q = b;
    {2} k = k_; long i = 0; u64 out = 0;
    {head} {{\n{body}{step}    }}{tail}\n    return {turn} * 8 + out;\n}}\n\n",
            a.0,
            b.0,
            r.pick(&["u8", "i16", "i32", "u32", "i64"]),
        );
        let entry = format!(
            "    {{ s{n}, {}, {}, {}, {}, {least}, {more}, {} }},\n",
            a.1, b.1, a.2 as u32, b.2 as u32, late as u32
        );
        (text, entry)
    }
}

/// The program of a seed.
fn program(seed: u64) -> String {
    let mut g = Gen {
        rng: Rng(seed.wrapping_mul(1_000_003)),
        d: INTS[0],
        a: INTS[0],
        b: INTS[0],
        around: false,
        index: true,
        by_two: false,
        two: [None; 3],
    };
    let count = 24;
    let (mut text, mut table) = (String::from(HEAD), String::new());
    for n in 0..count {
        let (f, entry) = g.function(n);
        text += &f;
        table += &entry;
    }
    let _ = write!(text, "#define N {count}\nstatic const struct test tests[N] = {{\n{table}}};\n");
    let count = 16;
    table.clear();
    for n in 0..count {
        let (f, entry) = g.search(n);
        text += &f;
        table += &entry;
    }
    let _ = write!(text, "#define M {count}\nstatic const struct search searches[M] = {{\n{table}}};\n");
    text + TAIL
}

fn works(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Runs a command that must succeed, and gives what it wrote.
fn run(c: &mut Command) -> String {
    let out = c.output().unwrap_or_else(|e| panic!("{c:?}: {e}"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{c:?}: {} {err}", out.status);
    String::from_utf8(out.stdout).expect("text")
}

const FLAGS: [&str; 4] = ["-fwrapv", "-fno-strict-aliasing", "-ffp-contract=off", "-w"];

#[test]
#[cfg(target_os = "linux")]
fn loops_compute_the_same_on_vectors() {
    let number = |name: &str, or: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or);
    let (programs, first) = (number("RYVEX_VECTOR_LOOPS", 4), number("RYVEX_VECTOR_SEED", 1));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("vector-loops-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = TempDir(dir);
    let cc = std::env::var("RYVEX_VECTOR_CC").unwrap_or_else(|_| if works("clang") { "clang" } else { "cc" }.into());
    let root = PathBuf::from(std::env::var_os("RYVEX_CROSS_ROOT").unwrap_or_else(|| "/".into()));
    let arm = root.join("usr/aarch64-linux-gnu");
    let arm = (arm.join("lib/libc.so.6").exists() && works("qemu-aarch64")).then_some(arm);
    if arm.is_none() {
        eprintln!("no C library or no QEMU for AArch64: the loops are not run there");
    }
    let native = cfg!(target_arch = "x86_64").then_some("x86_64-linux-gnu");
    let mut bad = vec![];
    for seed in first..first + programs {
        let src = dir.0.join("loops.c");
        std::fs::write(&src, program(seed)).unwrap();
        if let Some(keep) = std::env::var_os("RYVEX_VECTOR_KEEP") {
            std::fs::copy(&src, Path::new(&keep).join(format!("loops-{seed}.c"))).unwrap();
        }
        let build = |args: &[&str], out: &str| -> PathBuf {
            let exe = dir.0.join(out);
            run(Command::new(env!("CARGO_BIN_EXE_ryvex"))
                .args(["cc"])
                .args(args)
                .args(FLAGS)
                .arg(&src)
                .arg("-o")
                .arg(&exe));
            exe
        };
        let want = works(&cc).then(|| {
            let exe = dir.0.join("cc");
            run(Command::new(&cc).args(["-O1"]).args(FLAGS).arg(&src).arg("-o").arg(&exe));
            run(&mut Command::new(exe))
        });
        let mut got: Vec<(String, String)> = vec![];
        if native.is_some() {
            for level in ["-O0", "-O2"] {
                got.push((format!("x86_64 {level}"), run(&mut Command::new(build(&[level], "x64")))));
            }
        }
        if let Some(arm) = &arm {
            for level in ["-O0", "-O2"] {
                let exe = build(&["--target=aarch64-linux-gnu", level], "a64");
                got.push((format!("aarch64 {level}"), run(Command::new("qemu-aarch64").arg("-L").arg(arm).arg(exe))));
            }
        }
        let Some(want) = want.or_else(|| got.first().map(|g| g.1.clone())) else { return };
        for (what, text) in &got {
            let wrong: Vec<&str> = want
                .lines()
                .zip(text.lines())
                .filter(|(w, g)| w != g)
                .map(|(_, g)| g.split(' ').next().unwrap())
                .collect();
            if !wrong.is_empty() || want.lines().count() != text.lines().count() {
                bad.push(format!("seed {seed}, {what}: loops {}", wrong.join(" ")));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
