//! The atomic functions of the compilers of Microsoft (`_InterlockedAdd`,
//! `_InterlockedCompareExchange64`, `_interlockedbittestandset`...) and
//! their functions on a bit of memory (`_bittest`).
//!
//! `<intrin.h>` announces them, and a program may declare them itself: a
//! call is that of an ordinary function, which the unit has for its own, to
//! be inlined, when nothing in it defines it ([`crate::parse`]). Every one is
//! sequentially consistent, those whose names ask for less too.

use ryvex_codegen::Arch;

/// The type of a parameter or of a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `char`, `short`, `long` or `long long`, by its bytes.
    Int(u8),
    /// `unsigned char`.
    Byte,
    /// `void *`.
    Address,
    /// The address of an integer, or of a `void *` (0 bytes).
    To(u8),
}

/// A function: its result, its parameters and its body, where they are `a`,
/// `b`, `c` and `d`, of the types that the program gave them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub ret: Kind,
    pub params: Vec<Kind>,
    pub body: String,
}

/// The function of this name on Windows for `arch`.
pub fn find(name: &str, arch: Arch) -> Option<Function> {
    let arm = arch == Arch::Aarch64;
    if !arm && arch != Arch::X86_64 {
        return None;
    }
    if let Some(f) = bit_test(name) {
        return Some(f);
    }
    let base = name.strip_prefix("_Interlocked")?;
    // The weaker orders of ARM64, and the ones without a prefetch of x64.
    let weaker: &[&str] = if arm { &["_acq", "_rel", "_nf"] } else { &["_np"] };
    let base = weaker.iter().find_map(|w| base.strip_suffix(w)).unwrap_or(base);
    if base == "CompareExchange128" {
        // The high half of the new value, then the low one.
        let body = if arm {
            r#"{
    long long low, high, was_low = d[0], was_high = d[1];
    unsigned failed;
    __asm__ __volatile__("1:\n\tldaxp %0, %1, [%3]\n\tcmp %0, %4\n\tccmp %1, %5, #0, eq\n\tb.ne 2f\n\t"
        "stlxp %w2, %6, %7, [%3]\n\tcbnz %w2, 1b\n\tb 3f\n"
        "2:\n\tstlxp %w2, %0, %1, [%3]\n\tcbnz %w2, 1b\n3:"
        : "=&r"(low), "=&r"(high), "=&r"(failed)
        : "r"(a), "r"(was_low), "r"(was_high), "r"(c), "r"(b) : "memory", "cc");
    d[0] = low, d[1] = high;
    return low == was_low && high == was_high;
}"#
        } else {
            r#"{
    unsigned char same;
    __asm__ __volatile__("lock cmpxchg16b %1\n\tsete %0"
        : "=q"(same), "+m"(*(struct { long long half[2]; } volatile *)a), "+a"(d[0]), "+d"(d[1])
        : "b"(c), "c"(b) : "memory", "cc");
    return same;
}"#
        };
        let params = vec![Kind::To(8), Kind::Int(8), Kind::Int(8), Kind::To(8)];
        return Some(Function { ret: Kind::Byte, params, body: body.into() });
    }
    let digits = base.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let word = &base[..base.len() - digits.len()];
    let (word, bytes) = match (word.strip_suffix("Pointer"), digits) {
        (Some(word @ ("Exchange" | "CompareExchange")), "") => (word, 0),
        (None, "8") => (word, 1),
        (None, "16") => (word, 2),
        (None, "") => (word, 4),
        (None, "64") => (word, 8),
        _ => return None,
    };
    let (ty, value) = match bytes {
        0 => ("void *", Kind::Address),
        n => (c_type(n), Kind::Int(n)),
    };
    let (of, one) = (format!("({ty} volatile *)a"), vec![Kind::To(bytes)]);
    let two = vec![Kind::To(bytes), value];
    let (params, value_of) = match word {
        "Exchange" => (two, format!("__atomic_exchange_n({of}, ({ty})b, 5)")),
        "CompareExchange" => {
            (vec![Kind::To(bytes), value, value], format!("__sync_val_compare_and_swap({of}, ({ty})c, ({ty})b)"))
        }
        "ExchangeAdd" => (two, format!("__sync_fetch_and_add({of}, ({ty})b)")),
        "ExchangeSub" => (two, format!("__sync_fetch_and_sub({of}, ({ty})b)")),
        "Add" if arm && bytes >= 4 => (two, format!("__sync_add_and_fetch({of}, ({ty})b)")),
        "And" => (two, format!("__sync_fetch_and_and({of}, ({ty})b)")),
        "Or" => (two, format!("__sync_fetch_and_or({of}, ({ty})b)")),
        "Xor" => (two, format!("__sync_fetch_and_xor({of}, ({ty})b)")),
        "Increment" if bytes >= 2 => (one, format!("__sync_add_and_fetch({of}, 1)")),
        "Decrement" if bytes >= 2 => (one, format!("__sync_sub_and_fetch({of}, 1)")),
        _ => return None,
    };
    Some(Function { ret: value, params, body: format!("{{ return {value_of}; }}") })
}

fn c_type(bytes: u8) -> &'static str {
    match bytes {
        1 => "char",
        2 => "short",
        4 => "long",
        _ => "long long",
    }
}

/// A bit of memory, which may be outside the integer the address is of, as it
/// was; then set, cleared or turned over.
fn bit_test(name: &str) -> Option<Function> {
    let (atomic, rest) = match name.strip_prefix("_interlockedbittest") {
        Some(rest) => (true, rest),
        None => (false, name.strip_prefix("_bittest")?),
    };
    let (change, bytes) = match rest.strip_suffix("64") {
        Some(change) => (change, 8),
        None => (rest, 4),
    };
    let (ty, last, shift) = (c_type(bytes), 8 * bytes - 1, if bytes == 8 { 6 } else { 5 });
    let head = format!("{ty} volatile *p = ({ty} volatile *)a + (b >> {shift}); unsigned {ty} bit = (unsigned {ty})1");
    let head = format!("{head} << (b & {last})");
    let change = match (change, atomic) {
        ("", false) => String::new(),
        ("andset", false) => format!(" *p = ({ty})(old | bit);"),
        ("andreset", false) => format!(" *p = ({ty})(old & ~bit);"),
        ("andcomplement", false) => format!(" *p = ({ty})(old ^ bit);"),
        ("andset", true) => return Some(bit_function(bytes, head, format!("__sync_fetch_and_or(p, ({ty})bit)"), "")),
        ("andreset", true) => {
            return Some(bit_function(bytes, head, format!("__sync_fetch_and_and(p, ({ty})~bit)"), ""));
        }
        _ => return None,
    };
    Some(bit_function(bytes, head, "*p".into(), &change))
}

fn bit_function(bytes: u8, head: String, old: String, change: &str) -> Function {
    let ty = c_type(bytes);
    let body = format!("{{ {head}; unsigned {ty} old = (unsigned {ty}){old};{change} return (old & bit) != 0; }}");
    Function { ret: Kind::Byte, params: vec![Kind::To(bytes), Kind::Int(bytes)], body }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names() {
        let x64 = |name: &str| find(name, Arch::X86_64);
        assert_eq!(x64("_InterlockedIncrement").unwrap().params, [Kind::To(4)]);
        assert_eq!(x64("_InterlockedExchangePointer").unwrap().ret, Kind::Address);
        assert_eq!(x64("_InterlockedOr8").unwrap().params, [Kind::To(1), Kind::Int(1)]);
        assert!(x64("_InterlockedOr64_np").is_some() && x64("_interlockedbittestandreset64").is_some());
        assert_eq!(x64("_InterlockedCompareExchange128").unwrap().params.len(), 4);
        for name in ["_InterlockedAdd", "_InterlockedIncrement8", "_InterlockedOrPointer", "_InterlockedIncrement_acq"]
        {
            assert_eq!(x64(name), None, "{name}");
        }
        for name in
            ["_InterlockedExchange32", "_Interlocked", "_interlockedbittest", "_bittestandflip", "_Interlocked64"]
        {
            assert_eq!(x64(name), None, "{name}");
        }
        assert!(find("_InterlockedAdd64_acq", Arch::Aarch64).is_some());
        assert!(find("_InterlockedCompareExchange128_rel", Arch::Aarch64).is_some());
        assert_eq!(find("_InterlockedOr", Arch::I686), None);
    }
}
