//! `__builtin_cpu_supports` and `__builtin_cpu_is` of GCC and clang on x86:
//! what the processor that runs the program has, and which one it is.
//!
//! GCC and clang read `__cpu_model` of the library of the compiler, which is
//! not everywhere (Windows, a program linked by RYVEX alone). Here the unit
//! has functions of its own ([`own_functions`]), which ask the processor
//! once, by `cpuid`, and keep the answers. An extension with registers of
//! its own (AVX, AVX-512, AMX, APX) is there only if the system saves these
//! registers, which `xgetbv` says.
//!
//! The bits are those of the manuals of Intel and AMD, the names those of
//! GCC and clang.

/// What an extension needs of the system besides the processor: the bits of
/// the register XCR0 that say which registers are saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Saved {
    Nothing,
    /// Any: the instructions that save registers are there.
    Some,
    /// The registers of SSE and the high halves of those of AVX.
    Avx,
    /// Those, the masks and the registers of 64 bytes.
    Avx512,
    /// The tiles.
    Amx,
    /// The general registers from r16 on.
    Apx,
}

impl Saved {
    const ALL: [Saved; 5] = [Saved::Some, Saved::Avx, Saved::Avx512, Saved::Amx, Saved::Apx];

    fn bits(self) -> u32 {
        match self {
            Saved::Nothing => 0,
            // That of x87, which no system clears.
            Saved::Some => 0x1,
            Saved::Avx => 0x6,
            Saved::Avx512 => 0xe6,
            Saved::Amx => 0x6_0000,
            Saved::Apx => 0x8_0000,
        }
    }
}

/// The words of [`own_functions`]: what is known of the processor by itself
/// (the first bit says that the others are read), then the answers of
/// `cpuid`, then its vendor and its number in [`MODELS`].
const OWN: usize = 0;
const VENDOR: usize = 14;
const MODEL: usize = 15;

/// The answers kept: the word of each, the leaf, its part and the register
/// (eax, ebx, ecx, edx).
const ANSWERS: [(usize, u32, u32, usize); 13] = [
    (1, 1, 0, 2),
    (2, 1, 0, 3),
    (3, 7, 0, 1),
    (4, 7, 0, 2),
    (5, 7, 0, 3),
    (6, 7, 1, 0),
    (7, 7, 1, 3),
    (8, 0xd, 1, 0),
    (9, 0x8000_0001, 0, 2),
    (10, 0x8000_0001, 0, 3),
    (11, 0x8000_0008, 0, 1),
    (12, 0x14, 0, 1),
    (13, 0x19, 0, 1),
];

/// Extensions: the word, what the system must save, and the names, each with
/// its bit.
type Extensions = (usize, Saved, &'static [(&'static str, u32)]);

const EXTENSIONS: &[Extensions] = &[
    (OWN, Saved::Nothing, &[("avx10.1-256", 1), ("avx10.1", 2), ("avx10.1-512", 2)]),
    (OWN, Saved::Nothing, &[("avx10.2-256", 3), ("avx10.2-512", 4)]),
    (
        1,
        Saved::Nothing,
        &[
            ("sse3", 0),
            ("pclmul", 1),
            ("ssse3", 9),
            ("cmpxchg16b", 13),
            ("cx16", 13),
            ("sse4.1", 19),
            ("sse4.2", 20),
            ("movbe", 22),
            ("popcnt", 23),
            ("aes", 25),
            ("osxsave", 27),
            ("rdrnd", 30),
        ],
    ),
    (1, Saved::Some, &[("xsave", 26)]),
    (1, Saved::Avx, &[("fma", 12), ("avx", 28), ("f16c", 29)]),
    (2, Saved::Nothing, &[("cmpxchg8b", 8), ("cmov", 15), ("mmx", 23), ("fxsave", 24), ("sse", 25), ("sse2", 26)]),
    (
        3,
        Saved::Nothing,
        &[
            ("fsgsbase", 0),
            ("sgx", 2),
            ("bmi", 3),
            ("hle", 4),
            ("bmi2", 8),
            ("rtm", 11),
            ("rdseed", 18),
            ("adx", 19),
            ("clflushopt", 23),
            ("clwb", 24),
            ("sha", 29),
        ],
    ),
    (3, Saved::Avx, &[("avx2", 5)]),
    (
        3,
        Saved::Avx512,
        &[
            ("avx512f", 16),
            ("avx512dq", 17),
            ("avx512ifma", 21),
            ("avx512pf", 26),
            ("avx512er", 27),
            ("avx512cd", 28),
            ("avx512bw", 30),
            ("avx512vl", 31),
        ],
    ),
    (
        4,
        Saved::Nothing,
        &[
            ("prefetchwt1", 0),
            ("pku", 4),
            ("waitpkg", 5),
            ("shstk", 7),
            ("gfni", 8),
            ("rdpid", 22),
            ("cldemote", 25),
            ("movdiri", 27),
            ("movdir64b", 28),
            ("enqcmd", 29),
        ],
    ),
    (4, Saved::Avx, &[("vaes", 9), ("vpclmulqdq", 10)]),
    (
        4,
        Saved::Avx512,
        &[("avx512vbmi", 1), ("avx512vbmi2", 6), ("avx512vnni", 11), ("avx512bitalg", 12), ("avx512vpopcntdq", 14)],
    ),
    (5, Saved::Nothing, &[("uintr", 5), ("serialize", 14), ("tsxldtrk", 16), ("pconfig", 18), ("ibt", 20)]),
    (5, Saved::Avx512, &[("avx5124vnniw", 2), ("avx5124fmaps", 3), ("avx512vp2intersect", 8), ("avx512fp16", 23)]),
    (5, Saved::Amx, &[("amx-bf16", 22), ("amx-tile", 24), ("amx-int8", 25)]),
    (6, Saved::Nothing, &[("raoint", 3), ("cmpccxadd", 7), ("hreset", 22)]),
    (6, Saved::Avx, &[("sha512", 0), ("sm3", 1), ("sm4", 2), ("avxvnni", 4), ("avxifma", 23)]),
    (6, Saved::Avx512, &[("avx512bf16", 5)]),
    (6, Saved::Amx, &[("amx-fp16", 21)]),
    (7, Saved::Nothing, &[("prefetchi", 14), ("usermsr", 15)]),
    (7, Saved::Avx, &[("avxvnniint8", 4), ("avxneconvert", 5), ("avxvnniint16", 10)]),
    (7, Saved::Amx, &[("amx-complex", 8)]),
    (7, Saved::Apx, &[("apxf", 21)]),
    (8, Saved::Some, &[("xsaveopt", 0), ("xsavec", 1), ("xsaves", 3)]),
    (
        9,
        Saved::Nothing,
        &[
            ("lahf_lm", 0),
            ("abm", 5),
            ("lzcnt", 5),
            ("sse4a", 6),
            ("prfchw", 8),
            ("lwp", 15),
            ("tbm", 21),
            ("mwaitx", 29),
        ],
    ),
    (9, Saved::Avx, &[("xop", 11), ("fma4", 16)]),
    (10, Saved::Nothing, &[("lm", 29), ("3dnowp", 30), ("3dnow", 31)]),
    (11, Saved::Nothing, &[("clzero", 0), ("wbnoinvd", 9)]),
    (12, Saved::Nothing, &[("ptwrite", 4)]),
    // Key Locker, once the system has turned it on (and if the leaf 7 has
    // its bit).
    (13, Saved::Nothing, &[("aeskle", 0), ("kl", 0), ("widekl", 2)]),
];

/// The levels of x86-64: each has what the one before it has.
const LEVELS: [(&str, &str); 4] = [
    ("x86-64", "cmov cmpxchg8b fxsave lm mmx sse sse2"),
    ("x86-64-v2", "cmpxchg16b lahf_lm popcnt sse3 sse4.1 sse4.2 ssse3"),
    ("x86-64-v3", "avx avx2 bmi bmi2 f16c fma lzcnt movbe osxsave"),
    ("x86-64-v4", "avx512f avx512bw avx512cd avx512dq avx512vl"),
];

const INTEL: u32 = 1;
const AMD: u32 = 2;
const ZHAOXIN: u32 = 3;

/// Processors of a family: the family, and their first and last models.
type Range = (u8, u8, u8);

/// Processors that have the same names, and which they are.
type Named = (&'static [&'static str], &'static [Range]);

/// The processors: their vendor, the names of their kind, and those of each
/// with a number that counts from 1. The first range that has one says which
/// it is; one without a range is told from the one before it by what it has
/// ([`own_functions`]).
const MODELS: &[(u32, &[&str], &[Named])] = &[
    (INTEL, &["core2"], &[(&[], &[(6, 0x0f, 0x0f), (6, 0x16, 0x17), (6, 0x1d, 0x1d)])]),
    (INTEL, &["bonnell", "atom"], &[(&[], &[(6, 0x1c, 0x1c), (6, 0x26, 0x27), (6, 0x35, 0x36)])]),
    (
        INTEL,
        &["silvermont", "slm"],
        &[(
            &[],
            &[(6, 0x37, 0x37), (6, 0x4a, 0x4a), (6, 0x4c, 0x4d), (6, 0x5a, 0x5a), (6, 0x5d, 0x5d), (6, 0x75, 0x75)],
        )],
    ),
    (INTEL, &["goldmont"], &[(&[], &[(6, 0x5c, 0x5c), (6, 0x5f, 0x5f)])]),
    (INTEL, &["goldmont-plus"], &[(&[], &[(6, 0x7a, 0x7a)])]),
    (INTEL, &["tremont"], &[(&[], &[(6, 0x86, 0x86), (6, 0x8a, 0x8a), (6, 0x96, 0x96), (6, 0x9c, 0x9c)])]),
    (INTEL, &["sierraforest"], &[(&[], &[(6, 0xaf, 0xaf)])]),
    (INTEL, &["grandridge"], &[(&[], &[(6, 0xb6, 0xb6)])]),
    (INTEL, &["clearwaterforest"], &[(&[], &[(6, 0xdd, 0xdd)])]),
    (INTEL, &["knl"], &[(&[], &[(6, 0x57, 0x57)])]),
    (INTEL, &["knm"], &[(&[], &[(6, 0x85, 0x85)])]),
    (
        INTEL,
        &["corei7"],
        &[
            (&["nehalem"], &[(6, 0x1a, 0x1a), (6, 0x1e, 0x1f), (6, 0x2e, 0x2e)]),
            (&["westmere"], &[(6, 0x25, 0x25), (6, 0x2c, 0x2c), (6, 0x2f, 0x2f)]),
            (&["sandybridge"], &[(6, 0x2a, 0x2a), (6, 0x2d, 0x2d)]),
            (&["ivybridge"], &[(6, 0x3a, 0x3a), (6, 0x3e, 0x3e)]),
            (&["haswell"], &[(6, 0x3c, 0x3c), (6, 0x3f, 0x3f), (6, 0x45, 0x46)]),
            (&["broadwell"], &[(6, 0x3d, 0x3d), (6, 0x47, 0x47), (6, 0x4f, 0x4f), (6, 0x56, 0x56)]),
            (&["skylake"], &[(6, 0x4e, 0x4e), (6, 0x5e, 0x5e), (6, 0x8e, 0x8e), (6, 0x9e, 0x9e), (6, 0xa5, 0xa6)]),
            (&["skylake-avx512"], &[(6, 0x55, 0x55)]),
            (&["cascadelake"], &[]),
            (&["cooperlake"], &[]),
            (&["cannonlake"], &[(6, 0x66, 0x66)]),
            (&["icelake-client"], &[(6, 0x7d, 0x7e), (6, 0x9d, 0x9d)]),
            (&["icelake-server"], &[(6, 0x6a, 0x6a), (6, 0x6c, 0x6c)]),
            (&["tigerlake"], &[(6, 0x8c, 0x8d)]),
            (&["rocketlake"], &[(6, 0xa7, 0xa7)]),
            (&["sapphirerapids", "emeraldrapids"], &[(6, 0x8f, 0x8f), (6, 0xcf, 0xcf)]),
            (
                &["alderlake", "raptorlake", "meteorlake", "gracemont"],
                &[
                    (6, 0x97, 0x97),
                    (6, 0x9a, 0x9a),
                    (6, 0xaa, 0xaa),
                    (6, 0xac, 0xac),
                    (6, 0xb7, 0xb7),
                    (6, 0xba, 0xba),
                    (6, 0xbe, 0xbf),
                ],
            ),
            (&["graniterapids"], &[(6, 0xad, 0xad)]),
            (&["graniterapids-d"], &[(6, 0xae, 0xae)]),
            (&["arrowlake"], &[(6, 0xb5, 0xb5), (6, 0xc5, 0xc5)]),
            (&["arrowlake-s", "lunarlake"], &[(6, 0xbd, 0xbd), (6, 0xc6, 0xc6)]),
            (&["pantherlake"], &[(6, 0xcc, 0xcc)]),
            (&["diamondrapids"], &[(0x13, 1, 1)]),
        ],
    ),
    (
        AMD,
        &["amdfam10h", "amdfam10"],
        &[
            (&["barcelona"], &[(0x10, 2, 2)]),
            (&["shanghai"], &[(0x10, 4, 4)]),
            (&["istanbul"], &[(0x10, 8, 8)]),
            (&[], &[(0x10, 0, 0xff), (0x12, 0, 0xff)]),
        ],
    ),
    (AMD, &["btver1"], &[(&[], &[(0x14, 0, 0xff)])]),
    (
        AMD,
        &["amdfam15h"],
        &[
            (&["bdver2"], &[(0x15, 2, 2), (0x15, 0x10, 0x1f)]),
            (&["bdver1"], &[(0x15, 0, 0x0f)]),
            (&["bdver3"], &[(0x15, 0x30, 0x3f)]),
            (&["bdver4"], &[(0x15, 0x60, 0x7f)]),
            (&[], &[(0x15, 0, 0xff)]),
        ],
    ),
    (AMD, &["btver2"], &[(&[], &[(0x16, 0, 0xff)])]),
    (
        AMD,
        &["amdfam17h"],
        &[
            (&["znver1"], &[(0x17, 0, 0x2f)]),
            (
                &["znver2"],
                &[(0x17, 0x30, 0x3f), (0x17, 0x47, 0x47), (0x17, 0x60, 0x7f), (0x17, 0x84, 0x87), (0x17, 0x90, 0xaf)],
            ),
            (&[], &[(0x17, 0, 0xff)]),
        ],
    ),
    (
        AMD,
        &["amdfam19h"],
        &[
            (&["znver3"], &[(0x19, 0, 0x0f), (0x19, 0x20, 0x5f)]),
            (&["znver4"], &[(0x19, 0x10, 0x1f), (0x19, 0x60, 0x7f), (0x19, 0xa0, 0xaf)]),
            (&[], &[(0x19, 0, 0xff)]),
        ],
    ),
    (AMD, &["amdfam1ah"], &[(&["znver5"], &[(0x1a, 0, 0x77)]), (&[], &[(0x1a, 0, 0xff)])]),
    (
        ZHAOXIN,
        &[],
        &[(&["lujiazui", "zhaoxin_fam7h_lujiazui"], &[(7, 0x3b, 0x3b)]), (&["yongfeng"], &[(7, 0x5b, 0xff)])],
    ),
];

/// The words, and the bits of each, that the extension `name` needs; `None`
/// for a name that is not known.
pub fn supports(name: &str) -> Option<Vec<(usize, u32)>> {
    if let Some(level) = LEVELS.iter().position(|l| l.0 == name) {
        let mut words: Vec<(usize, u32)> = vec![];
        for (word, bits) in
            LEVELS[..=level].iter().flat_map(|l| l.1.split(' ')).flat_map(|n| supports(n).expect("an extension"))
        {
            match words.iter_mut().find(|w| w.0 == word) {
                Some(w) => w.1 |= bits,
                None => words.push((word, bits)),
            }
        }
        return Some(words);
    }
    let bit = |names: &[(&str, u32)]| names.iter().find(|n| n.0 == name).map(|n| 1 << n.1);
    EXTENSIONS.iter().find_map(|(word, _, names)| Some(vec![(*word, bit(names)?)]))
}

/// The word that says whether the processor is `name`, and the first and the
/// last of its values that do; `None` for a name that is not known.
pub fn is(name: &str) -> Option<(usize, u32, u32)> {
    match name {
        "intel" => return Some((VENDOR, INTEL, INTEL)),
        "amd" => return Some((VENDOR, AMD, AMD)),
        _ => {}
    }
    let mut next = 1;
    for (_, kind, models) in MODELS {
        let last = next + models.len() as u32 - 1;
        if kind.contains(&name) {
            return Some((MODEL, next, last));
        }
        if let Some(i) = models.iter().position(|m| m.0.contains(&name)) {
            return Some((MODEL, next + i as u32, next + i as u32));
        }
        next = last + 1;
    }
    None
}

/// Every name of [`supports`] and of [`is`], for the tests.
#[doc(hidden)]
pub fn names() -> (Vec<&'static str>, Vec<&'static str>) {
    let extensions = EXTENSIONS.iter().flat_map(|e| e.2).map(|n| n.0).chain(LEVELS.iter().map(|l| l.0));
    let models = MODELS.iter().flat_map(|m| m.1.iter().chain(m.2.iter().flat_map(|n| n.0)));
    (extensions.collect(), ["intel", "amd"].iter().chain(models).copied().collect())
}

/// The functions of a unit that asks the processor, in C: `__ryvex_cpu_init`
/// reads it, once; `__ryvex_cpu_has` says whether it has every bit of a
/// word; `__ryvex_cpu_is`, whether a word is from a number to another. Two
/// threads that read it at the same time write the same.
pub fn own_functions() -> String {
    let answers: String = ANSWERS
        .iter()
        .map(|(word, leaf, part, register)| {
            // The part of a leaf that has several is asked only if it has it.
            let there = if *part == 0 { String::new() } else { " && __ryvex_cpuid(7, 0, r)[0] >= 1".into() };
            let there = if *leaf == 7 { there } else { String::new() };
            format!(
                "    if (leaf[{leaf:#x}u >> 31] >= {leaf:#x}u{there})\n        n[{word}] = __ryvex_cpuid({leaf:#x}u, \
                 {part}, r)[{register}];\n"
            )
        })
        .collect();
    let mut saved = String::new();
    for kind in Saved::ALL {
        let bits = kind.bits();
        // (AVX itself, for what works on its registers.)
        let avx = if matches!(kind, Saved::Avx | Saved::Avx512) { " || !(n[1] >> 28 & 1)" } else { "" };
        saved += &format!("    if ((saved & {bits:#x}) != {bits:#x}{avx}) {{\n");
        for word in 0..ANSWERS.len() + 1 {
            let of_kind = EXTENSIONS.iter().filter(|e| e.0 == word && e.1 == kind);
            let bits = of_kind.flat_map(|e| e.2).fold(0u32, |m, n| m | 1 << n.1);
            if bits != 0 {
                saved += &format!("        n[{word}] &= {:#x};\n", !bits);
            }
        }
        saved += "    }\n";
    }
    let (mut models, mut next) = (String::new(), 0);
    for (vendor, _, named) in MODELS {
        for (_, ranges) in *named {
            next += 1;
            for (family, first, last) in *ranges {
                models += &format!("    {{{vendor}, {family}, {first}, {last}, {next}}},\n");
            }
        }
    }
    let (_, skylake, _) = is("skylake-avx512").expect("a processor of the table");
    OWN_FUNCTIONS
        .replace("ANSWERS", &answers)
        .replace("SAVED", &saved)
        .replace("MODELS", &models)
        .replace("SKYLAKE", &skylake.to_string())
}

const OWN_FUNCTIONS: &str = r#"
static unsigned int __ryvex_cpu[16];
static const unsigned char __ryvex_cpu_models[][5] = {
MODELS};
static unsigned int *__ryvex_cpuid(unsigned int leaf, unsigned int part, unsigned int *r) {
    __asm__ __volatile__("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "0"(leaf), "2"(part));
    return r;
}
static int __ryvex_cpu_init(void) {
    unsigned int n[16], leaf[2], r[4], family, model, saved = 0, high = 0, i;
    if (__atomic_load_n(&__ryvex_cpu[0], 2))
        return 0;
    for (i = 0; i < 16; i++)
        n[i] = 0;
    leaf[1] = __ryvex_cpuid(0x80000000u, 0, r)[0];
    if (!(leaf[1] >> 31))
        leaf[1] = 0;
    leaf[0] = __ryvex_cpuid(0, 0, r)[0];
    if (r[1] == 0x756e6547 && r[3] == 0x49656e69 && r[2] == 0x6c65746e)
        n[14] = 1;
    else if (r[1] == 0x68747541 && r[3] == 0x69746e65 && r[2] == 0x444d4163)
        n[14] = 2;
    else if (r[1] == 0x746e6543 && r[3] == 0x48727561 && r[2] == 0x736c7561
        || r[1] == 0x68532020 && r[3] == 0x68676e61 && r[2] == 0x20206961)
        n[14] = 3;
ANSWERS
    if (!(n[4] >> 23 & 1))
        n[13] = 0;
    if (n[1] >> 27 & 1)
        __asm__ __volatile__("xgetbv" : "=a"(saved), "=d"(high) : "c"(0));
    if (n[7] >> 19 & 1 && leaf[0] >= 0x24 && (saved & 0xe6) == 0xe6) {
        __ryvex_cpuid(0x24, 0, r);
        i = r[1] & 0xff;
        if (i >= 1)
            n[0] |= (r[1] >> 17 & 1) << 1 | (r[1] >> 18 & 1) << 2;
        if (i >= 2)
            n[0] |= (r[1] >> 17 & 1) << 3 | (r[1] >> 18 & 1) << 4;
    }
    __ryvex_cpuid(1, 0, r);
    family = r[0] >> 8 & 15;
    model = r[0] >> 4 & 15;
    if (family == 6 || family == 7 || family == 15)
        model |= (r[0] >> 16 & 15) << 4;
    if (family == 15)
        family += r[0] >> 20 & 255;
    for (i = 0; i < sizeof __ryvex_cpu_models / sizeof __ryvex_cpu_models[0]; i++) {
        const unsigned char *m = __ryvex_cpu_models[i];
        if (m[0] == n[14] && m[1] == family && m[2] <= model && model <= m[3]) {
            n[15] = m[4];
            break;
        }
    }
    if (n[15] == SKYLAKE)
        n[15] += n[6] >> 5 & 1 ? 2 : n[4] >> 11 & 1;
SAVED
    for (i = 1; i < 16; i++)
        __atomic_store_n(&__ryvex_cpu[i], n[i], 0);
    __atomic_store_n(&__ryvex_cpu[0], n[0] | 1, 3);
    return 0;
}
static int __ryvex_cpu_has(unsigned int word, unsigned int bits) {
    __ryvex_cpu_init();
    return (__ryvex_cpu[word] & bits) == bits;
}
static int __ryvex_cpu_is(unsigned int word, unsigned int first, unsigned int last) {
    __ryvex_cpu_init();
    return first <= __ryvex_cpu[word] && __ryvex_cpu[word] <= last;
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// No two names, no two bits of a word that have different needs, and
    /// every range where a processor before it does not hide it whole.
    #[test]
    fn the_tables() {
        let mut names = std::collections::HashSet::new();
        for (word, _, extensions) in EXTENSIONS {
            assert!(*word <= ANSWERS.len());
            for (name, bit) in *extensions {
                assert!(names.insert(*name), "{name}");
                assert_eq!(supports(name), Some(vec![(*word, 1 << bit)]));
            }
        }
        assert_eq!(supports("x86-64-v4").unwrap().len(), 5);
        assert_eq!((supports("avx51f"), supports(""), is("")), (None, None, None));
        for (_, kind, named) in MODELS {
            for name in kind.iter().chain(named.iter().flat_map(|n| n.0)) {
                assert!(names.insert(*name), "{name}");
                assert!(is(name).is_some_and(|(_, first, last)| 0 < first && first <= last && last < 256), "{name}");
            }
        }
        let (_, first, last) = is("corei7").unwrap();
        assert_eq!(is("nehalem"), Some((MODEL, first, first)));
        assert_eq!(is("diamondrapids"), Some((MODEL, last, last)));
    }
}
