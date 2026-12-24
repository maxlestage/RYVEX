//! The functions of `<arm_neon.h>` and those of `<arm_acle.h>` that need an
//! extension of the processor, which RYVEX knows as it knows those of x86
//! ([`crate::simd`]): the header declares the types and says that the
//! functions are there ([`MARKER`]), a table gives each its types, the
//! extension it needs and what computes it ([`mod@table`]), and the generator
//! of code makes instructions of its call.
//!
//! The table has a line for each family; its names, which are thousands, are
//! spread out when the first of them is read.

mod table;

use ryvex_codegen::cpu::Features;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The types that `<arm_neon.h>` and `<arm_acle.h>` declare for the parser
/// to know that they were included.
pub const MARKER: &str = "__ryvex_neon_functions";
pub const ACLE_MARKER: &str = "__ryvex_acle_functions";

/// The element of a vector, or a scalar: its kind (`s` and `u` for the
/// integers, `p` for the polynomials, `f` for the floats) and its bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elem {
    pub kind: char,
    pub bits: u32,
}

impl Elem {
    /// Its name in the functions, `s8`.
    fn name(self) -> String {
        format!("{}{}", self.kind, self.bits)
    }

    fn word(self) -> &'static str {
        match self.kind {
            's' => "int",
            'u' => "uint",
            'p' => "poly",
            _ => "float",
        }
    }

    pub fn is_float(self) -> bool {
        self.kind == 'f'
    }

    /// Whether a value of it is a float of the IR: one of 16 bits is an
    /// integer, that of its bits.
    pub fn in_float(self) -> bool {
        self.is_float() && self.bits != 16
    }

    /// Its elements in a vector of 8 or 16 bytes.
    pub fn count(self, whole: bool) -> u32 {
        if whole { 128 / self.bits } else { 64 / self.bits }
    }
}

/// The type of a parameter or of a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Void,
    Scalar(Elem),
    /// A vector of 16 bytes, or of 8.
    Vector(Elem, bool),
    /// A structure of 2 to 4 vectors.
    Several(Elem, bool, u8),
    Pointer {
        elem: Elem,
        written: bool,
    },
    /// The number of a lane of the vector before it, less than this.
    Lane(u32),
    /// A constant between these two.
    Constant(u32, u32),
}

impl Kind {
    /// The name of its type in the headers.
    pub fn type_name(self) -> Option<String> {
        Some(match self {
            Kind::Void | Kind::Lane(_) | Kind::Constant(..) => return None,
            Kind::Scalar(e) | Kind::Pointer { elem: e, .. } => format!("{}{}_t", e.word(), e.bits),
            Kind::Vector(e, q) => format!("{}{}x{}_t", e.word(), e.bits, e.count(q)),
            Kind::Several(e, q, n) => format!("{}{}x{}x{n}_t", e.word(), e.bits, e.count(q)),
        })
    }
}

/// What computes a function.
#[derive(Clone, Debug)]
pub enum How {
    /// One instruction on the parameters in their order.
    Instruction {
        name: String,
        /// The first parameter is where the result goes.
        tied: bool,
        /// The last two change places.
        swapped: bool,
        /// Compared with zero.
        zero: bool,
    },
    /// What a function of the generator of code makes, with words of the
    /// table for it.
    Verb { name: &'static str, tied: bool, words: String },
}

/// A function.
#[derive(Clone, Debug)]
pub struct Row {
    pub name: String,
    /// The extension of the processor it needs, by its name for `-march`,
    /// empty for none.
    pub extension: &'static str,
    pub needs: Features,
    pub ret: Kind,
    pub params: Vec<Kind>,
    pub how: How,
}

/// The function `name`.
pub fn find(name: &str) -> Option<&'static Row> {
    table().get(name)
}

/// The names of the functions of `<arm_acle.h>` alone.
pub fn of_acle(name: &str) -> bool {
    name.starts_with("__")
}

/// Every function, for the tests, in the order of their names.
pub fn all() -> Vec<&'static Row> {
    let mut out: Vec<&Row> = table().values().collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn table() -> &'static HashMap<String, Row> {
    static ALL: OnceLock<HashMap<String, Row>> = OnceLock::new();
    ALL.get_or_init(|| {
        let mut out = HashMap::new();
        for line in table::TABLE.lines().filter(|l| !l.is_empty()) {
            for row in family(line) {
                let old = out.insert(row.name.clone(), row);
                debug_assert!(old.is_none(), "twice in the table: {old:?}");
            }
        }
        for row in reinterpretations() {
            out.insert(row.name.clone(), row);
        }
        out
    })
}

/// The vectors of a line, those of its names.
#[derive(Clone, Copy)]
struct Form {
    whole: bool,
    high: bool,
}

/// The functions of a line.
fn family(line: &'static str) -> Vec<Row> {
    let columns: Vec<&'static str> = line.split('|').map(str::trim).collect();
    let [names, types, signature, how, ..] = columns[..] else { panic!("a line of the table: {line}") };
    let extension = columns.get(4).copied().unwrap_or("");
    let needs = match extension {
        "" => Features::BASELINE,
        e => e.split('+').fold(Features::BASELINE, |all, e| {
            all.with(Features::named_aarch64(e).expect("an extension of the table"))
        }),
    };
    // The vector and its lane, or the scalar.
    let by: &[(&str, &str, &str)] = if names.contains("[n]") {
        &[("[n]", "_lane", "d l"), ("[n]", "_laneq", "q l"), ("[n]", "_n", "t")]
    } else if names.contains("[l]") {
        &[("[l]", "_lane", "d l"), ("[l]", "_laneq", "q l")]
    } else {
        &[("", "", "")]
    };
    let two = |c: char| if names.contains(c) { &[false, true][..] } else { &[false][..] };
    let mut out = vec![];
    for elem in types.split_whitespace().flat_map(elements) {
        for &(mark, name, codes) in by {
            let (names, signature) = match mark {
                "" => (names.to_string(), signature.to_string()),
                m => (names.replace(m, name), signature.replace(m, codes)),
            };
            for &whole in two('*') {
                for &high in two('+') {
                    let name = names
                        .replace('*', if whole { "q" } else { "" })
                        .replace('+', if high { "_high" } else { "" })
                        .replace('%', letter(elem.bits))
                        .replace('.', &format!("_{}", elem.name()));
                    let mut params: Vec<Kind> = vec![];
                    for code in signature.split_whitespace() {
                        params.push(kind(code, elem, Form { whole, high }, params.last().copied()));
                    }
                    let ret = params.remove(0);
                    let how = way(how, elem, name.contains("_high"));
                    out.push(Row { name, extension, needs, ret, params, how });
                }
            }
        }
    }
    out
}

/// The letter of a scalar register of so many bits.
fn letter(bits: u32) -> &'static str {
    match bits {
        8 => "b",
        16 => "h",
        32 => "s",
        _ => "d",
    }
}

/// The types of a word: `i8-32`, `f32`.
fn elements(word: &str) -> Vec<Elem> {
    let (first, last) = word[1..].split_once('-').unwrap_or((&word[1..], &word[1..]));
    let (first, last): (u32, u32) = (first.parse().expect("bits"), last.parse().expect("bits"));
    let kinds: &[char] = match word.as_bytes()[0] {
        b'i' => &['s', 'u'],
        b's' => &['s'],
        b'u' => &['u'],
        b'p' => &['p'],
        _ => &['f'],
    };
    let sizes = [8, 16, 32, 64, 128].into_iter().filter(|b| (first..=last).contains(b));
    sizes.flat_map(|bits| kinds.iter().map(move |&kind| Elem { kind, bits })).collect()
}

/// The type a code of the signature says, of a function on `elem`.
fn kind(code: &str, elem: Elem, form: Form, before: Option<Kind>) -> Kind {
    let lanes = match before {
        Some(Kind::Vector(e, q) | Kind::Several(e, q, _)) => e.count(q),
        _ => 0,
    };
    if let Some(range) = code.strip_prefix('#') {
        let number = |s: &str| match s {
            "B" => elem.bits,
            "B-1" => elem.bits - 1,
            "H" => elem.bits / 2,
            "N-1" => lanes - 1,
            n => n.parse().expect("a number of the table"),
        };
        let (low, high) = range.split_once(':').expect("a range of the table");
        return Kind::Constant(number(low), number(high));
    }
    match code {
        "-" => return Kind::Void,
        "&t" => return Kind::Pointer { elem, written: false },
        "*t" => return Kind::Pointer { elem, written: true },
        "l" => return Kind::Lane(lanes),
        _ => {}
    }
    let (mut elem, mut code) = (elem, code);
    if let Some(other) = code.strip_prefix('=') {
        let end = other.rfind(|c: char| c.is_ascii_digit()).expect("bits") + 1;
        (elem, code) = (elements(&other[..end])[0], &other[end..]);
    }
    loop {
        let c = code.chars().next().expect("a shape");
        code = &code[1..];
        let whole = match c {
            'u' | 's' | 'p' | 'f' => {
                elem.kind = c;
                continue;
            }
            'w' => {
                elem.bits *= 2;
                continue;
            }
            'n' => {
                elem.bits /= 2;
                continue;
            }
            't' => return Kind::Scalar(elem),
            'd' => false,
            'q' => true,
            'v' => form.whole,
            'h' => form.high,
            _ => panic!("a code of the table: {c}"),
        };
        return match code.parse() {
            Ok(n) => Kind::Several(elem, whole, n),
            Err(_) => Kind::Vector(elem, whole),
        };
    }
}

/// What computes a function on `elem`, from the last words of the line.
fn way(text: &'static str, elem: Elem, high: bool) -> How {
    let sign = match elem.kind {
        's' => "s",
        'f' => "f",
        _ => "u",
    };
    let named = |s: &str| {
        let comparison = |of: [&'static str; 3]| of[usize::from(elem.kind != 's') + usize::from(elem.is_float())];
        match s {
            "?eq" => return comparison(["cmeq", "cmeq", "fcmeq"]).to_string(),
            "?ge" => return comparison(["cmge", "cmhs", "fcmge"]).to_string(),
            "?gt" => return comparison(["cmgt", "cmhi", "fcmgt"]).to_string(),
            "?le" => return comparison(["cmle", "", "fcmle"]).to_string(),
            "?lt" => return comparison(["cmlt", "", "fcmlt"]).to_string(),
            _ => {}
        }
        s.replace('~', sign).replace('^', if elem.is_float() { "f" } else { "" })
    };
    if let Some(verb) = text.strip_prefix('@') {
        let (name, words) = verb.split_once(' ').unwrap_or((verb, ""));
        let tied = name.ends_with('*');
        return How::Verb { name: name.trim_end_matches('*'), tied, words: named(words) };
    }
    let (tied, swapped, zero) =
        (text.ends_with('*'), text.ends_with('<'), text.starts_with('?') && text.ends_with('0'));
    let word = text.trim_end_matches(['*', '<']);
    let mut name = named(if zero { word.trim_end_matches('0') } else { word });
    if high {
        name.push('2');
    }
    How::Instruction { name, tied, swapped, zero }
}

/// `vreinterpret_u8_s16` and the others: the same bits as other elements.
fn reinterpretations() -> Vec<Row> {
    let elems: Vec<Elem> = "i8-64 p8 p16 p64 p128 f16 f32 f64".split_whitespace().flat_map(elements).collect();
    let mut out = vec![];
    for whole in [false, true] {
        // One of 128 bits is a scalar.
        let of = |e: Elem| if e.bits == 128 { Kind::Scalar(e) } else { Kind::Vector(e, whole) };
        for &to in elems.iter().filter(|e| whole || e.bits < 128) {
            for &from in elems.iter().filter(|e| (whole || e.bits < 128) && **e != to) {
                out.push(Row {
                    name: format!("vreinterpret{}_{}_{}", if whole { "q" } else { "" }, to.name(), from.name()),
                    extension: "",
                    needs: Features::BASELINE,
                    ret: of(to),
                    params: vec![of(from)],
                    how: How::Verb { name: "cast", tied: false, words: String::new() },
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_are_spread_out() {
        let types = |name: &str| {
            let row = find(name).unwrap_or_else(|| panic!("{name}"));
            let of = |k: &Kind| k.type_name().unwrap_or(format!("{k:?}"));
            let params: Vec<String> = row.params.iter().map(of).collect();
            format!("{} ({}) {:?}", of(&row.ret), params.join(", "), row.how)
        };
        assert!(types("vaddq_s8").starts_with("int8x16_t (int8x16_t, int8x16_t) Instruction { name: \"add\""));
        assert!(types("vaddl_high_u16").contains("uint32x4_t (uint16x8_t, uint16x8_t) Instruction { name: \"uaddl2\""));
        assert!(types("vmlal_high_laneq_s32").contains("int64x2_t (int64x2_t, int32x4_t, int32x4_t, Lane(4))"));
        assert!(types("vqshrunh_n_s16").contains("uint8_t (int16_t, Constant(1, 8))"));
        assert!(types("vcgeq_f64").contains("uint64x2_t (float64x2_t, float64x2_t) Instruction { name: \"fcmge\""));
        assert!(types("vld3q_lane_p16").contains("poly16x8x3_t (poly16_t, poly16x8x3_t, Lane(8))"));
        assert!(types("vdotq_laneq_u32").contains("(uint32x4_t, uint8x16_t, uint8x16_t, Constant(0, 3))"));
        assert!(types("vreinterpretq_p128_f64").contains("poly128_t (float64x2_t)"));
        assert!(types("vcvt_high_f16_f32").contains("float16x8_t (float16x4_t, float32x4_t) Instruction"));
        assert!(types("vcvth_n_u64_f16").contains("uint64_t (float16_t, Constant(1, 16))"));
        assert_eq!(find("vaddh_f16").unwrap().extension, "fp16");
        assert_eq!(find("vcmlaq_f16").unwrap().extension, "fp16+fcma");
        assert_eq!(find("vget_lane_f16").unwrap().extension, "");
        assert!(find("vadd_n_f16").is_none());
        assert_eq!(find("__crc32d").unwrap().extension, "crc");
        assert!(find("vadd_n_s8").is_none());
        assert!(all().len() > 3500, "{}", all().len());
        for row in all() {
            if let How::Instruction { name, .. } = &row.how {
                assert!(!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric()), "{row:?}");
            }
        }
    }
}
