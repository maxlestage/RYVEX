//! A preprocessed unit, and what the optimizer has to know of the options,
//! as bytes: what a build sends to a worker that compiles the unit in its
//! place (`ryvex cc --workers`). A worker reads no file: the headers, the
//! macros and the options of the preprocessor stay where they are, and what
//! is sent is what [`crate::lower`] reads of the unit, with the places of
//! its tokens (the debugging information says them).
//!
//! The texts of the files are left out: only what a diagnostic shows needs
//! them, and a unit of which something is said is compiled where its files
//! are.
//!
//! The form belongs to one version of RYVEX, as that of the IR
//! ([`ryvex_ir::binary`]). Damaged bytes are an error, never a panic.

use crate::conversions::Conversions;
use crate::diag::{Lines, Loc, SourceFile, SourceMap};
use crate::lex::{Kind, Token};
use crate::parse::{Pragmas, TargetPragma, WeakPragma};
use crate::sanitize::{Checks, Sanitize};
use crate::{Dialect, FpContract, Level, Options, Preprocessed, StackGuard, StackProtector, abi};
use ryvex_codegen::Target;
use ryvex_codegen::cpu::Features;
use ryvex_ir::binary::{Reader, Writer};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;

const KINDS: [Kind; 9] =
    [Kind::Ident, Kind::Name, Kind::Number, Kind::Char, Kind::Str, Kind::Punct, Kind::Other, Kind::Comment, Kind::Eof];

const CONTRACTS: [FpContract; 4] = [FpContract::Off, FpContract::On, FpContract::Fast, FpContract::FastHonorPragmas];

const LEVELS: [Level; 3] = [Level::O0, Level::O1, Level::O2];

const PROTECTORS: [StackProtector; 4] =
    [StackProtector::Off, StackProtector::Basic, StackProtector::Strong, StackProtector::All];

/// The place of `x` in the list of its kind.
fn place<T: PartialEq>(all: &[T], x: &T) -> u8 {
    all.iter().position(|y| y == x).expect("every value is in the list of its kind") as u8
}

/// What damaged bytes give.
type Read<T> = Option<T>;

fn one_of<T: Copy>(r: &mut Reader, all: &[T]) -> Read<T> {
    all.get(r.u8().ok()? as usize).copied()
}

fn list<T>(r: &mut Reader, mut item: impl FnMut(&mut Reader) -> Read<T>) -> Read<Vec<T>> {
    let n = r.count().ok()?;
    let mut out = Vec::with_capacity(n.min(1 << 16));
    for _ in 0..n {
        out.push(item(r)?);
    }
    Some(out)
}

fn write_loc(w: &mut Writer, loc: Loc) {
    w.uint(loc.file.into());
    w.uint(loc.line.into());
    w.uint(loc.col.into());
}

fn read_loc(r: &mut Reader) -> Read<Loc> {
    let mut one = || u32::try_from(r.uint().ok()?).ok();
    Some(Loc { file: one()?, line: one()?, col: one()? })
}

fn index(r: &mut Reader) -> Read<usize> {
    usize::try_from(r.uint().ok()?).ok()
}

fn maybe(b: Option<bool>) -> u8 {
    b.map_or(0, |b| 1 + b as u8)
}

fn read_maybe(r: &mut Reader) -> Read<Option<bool>> {
    one_of(r, &[None, Some(false), Some(true)])
}

/// The extensions of a processor, by their names; `None` for some that have
/// no name.
fn features(cpu: Features) -> Option<String> {
    let names = cpu.names();
    (Features::parse_names(&names) == Some(cpu)).then_some(names)
}

/// The tokens: each text is written once, and each place as what changes
/// from the one before.
fn write_tokens(w: &mut Writer, tokens: &[Token]) {
    w.uint(tokens.len() as u64);
    let mut texts: HashMap<&str, u64> = HashMap::new();
    let mut at = Loc::default();
    for t in tokens {
        let moved = t.loc.file != at.file;
        w.u8(place(&KINDS, &t.kind) | (t.bol as u8) << 4 | (t.space as u8) << 5 | (moved as u8) << 6);
        let new = texts.len() as u64 + 1;
        match texts.get(&*t.text) {
            Some(&i) => w.uint(i),
            None => {
                w.uint(0);
                w.str(&t.text);
                texts.insert(&t.text, new);
            }
        }
        if moved {
            w.uint(t.loc.file.into());
        }
        w.int(i64::from(t.loc.line) - i64::from(at.line));
        w.uint(t.loc.col.into());
        at = t.loc;
    }
}

fn read_tokens(r: &mut Reader) -> Read<Vec<Token>> {
    let mut texts: Vec<Rc<str>> = vec![];
    let mut at = Loc::default();
    list(r, |r| {
        let head = r.u8().ok()?;
        if head & 0x80 != 0 {
            return None;
        }
        let kind = *KINDS.get((head & 15) as usize)?;
        let text = match index(r)? {
            0 => {
                texts.push(r.str().ok()?.into());
                texts.last()?.clone()
            }
            i => texts.get(i - 1)?.clone(),
        };
        if head & 64 != 0 {
            at.file = u32::try_from(r.uint().ok()?).ok()?;
        }
        at.line = u32::try_from(i64::from(at.line).checked_add(r.int().ok()?)?).ok()?;
        at.col = u32::try_from(r.uint().ok()?).ok()?;
        Some(Token { kind, text, loc: at, bol: head & 16 != 0, space: head & 32 != 0, hide: None })
    })
}

fn write_map(w: &mut Writer, map: &SourceMap) {
    w.uint(map.files.len() as u64);
    for SourceFile { name, path, text: _, system, said } in &map.files {
        w.str(name);
        // A path that is no text is not sent ([`Preprocessed::to_bytes`]).
        w.opt_str(path.as_ref().and_then(|p| p.to_str()));
        w.bool(*system);
        w.bool(*said);
    }
    let said: Vec<(Loc, u32, u32)> = map.lines.all();
    w.uint(said.len() as u64);
    for (from, file, line) in said {
        write_loc(w, from);
        w.uint(file.into());
        w.uint(line.into());
    }
}

fn read_map(r: &mut Reader) -> Read<SourceMap> {
    let files = list(r, |r| {
        let name = r.str().ok()?;
        let path = r.opt_str().ok()?.map(PathBuf::from);
        Some(SourceFile { name, path, text: "".into(), system: r.bool().ok()?, said: r.bool().ok()? })
    })?;
    let mut lines = Lines::default();
    list(r, |r| {
        let from = read_loc(r)?;
        lines.say(from, u32::try_from(r.uint().ok()?).ok()?, u32::try_from(r.uint().ok()?).ok()?);
        Some(())
    })?;
    Some(SourceMap { files, lines })
}

fn write_pragmas(w: &mut Writer, p: &Pragmas) -> Option<()> {
    // The files of the system and the lines are those of the map.
    let Pragmas { packs, visibilities, contracts, fenvs, fenv, weaks, targets, diagnostics, system_files: _, lines: _ } =
        p;
    w.uint(packs.len() as u64);
    for &(at, pack) in packs {
        w.uint(at as u64);
        w.uint(pack);
    }
    w.uint(visibilities.len() as u64);
    for (at, hidden, text) in visibilities {
        w.uint(*at as u64);
        w.u8(maybe(*hidden));
        w.str(text);
    }
    w.uint(contracts.len() as u64);
    for &(at, contract, loc) in contracts {
        w.uint(at as u64);
        w.u8(contract.map_or(0, |c| 1 + place(&CONTRACTS, &c)));
        write_loc(w, loc);
    }
    w.uint(fenvs.len() as u64);
    for &(at, on, loc) in fenvs {
        w.uint(at as u64);
        w.bool(on);
        write_loc(w, loc);
    }
    w.bool(*fenv);
    w.uint(weaks.len() as u64);
    for WeakPragma { name, target, loc } in weaks {
        w.str(name);
        w.opt_str(target.as_deref());
        write_loc(w, *loc);
    }
    w.uint(targets.len() as u64);
    for TargetPragma { at, cpu, clang, text, loc } in targets {
        w.uint(*at as u64);
        w.str(&features(*cpu)?);
        w.bool(*clang);
        w.str(text);
        write_loc(w, *loc);
    }
    w.uint(diagnostics.len() as u64);
    for (at, said, text) in diagnostics {
        w.uint(*at as u64);
        w.bytes.extend_from_slice(&said.key());
        w.str(text);
    }
    Some(())
}

fn read_conversions(r: &mut Reader) -> Read<Conversions> {
    let mut key = [0; 5];
    for k in &mut key {
        *k = r.u8().ok()?;
    }
    Conversions::of_key(key)
}

fn read_pragmas(r: &mut Reader, map: &SourceMap) -> Read<Pragmas> {
    Some(Pragmas {
        packs: list(r, |r| Some((index(r)?, r.uint().ok()?)))?,
        visibilities: list(r, |r| Some((index(r)?, read_maybe(r)?, r.str().ok()?)))?,
        contracts: list(r, |r| {
            let at = index(r)?;
            let contract = match r.u8().ok()? {
                0 => None,
                c => Some(*CONTRACTS.get(c as usize - 1)?),
            };
            Some((at, contract, read_loc(r)?))
        })?,
        fenvs: list(r, |r| Some((index(r)?, r.bool().ok()?, read_loc(r)?)))?,
        fenv: r.bool().ok()?,
        weaks: list(r, |r| {
            let name = r.str().ok()?.into();
            Some(WeakPragma { name, target: r.opt_str().ok()?.map(Rc::from), loc: read_loc(r)? })
        })?,
        targets: list(r, |r| {
            Some(TargetPragma {
                at: index(r)?,
                cpu: Features::parse_names(&r.str().ok()?)?,
                clang: r.bool().ok()?,
                text: r.str().ok()?,
                loc: read_loc(r)?,
            })
        })?,
        diagnostics: list(r, |r| Some((index(r)?, read_conversions(r)?, r.str().ok()?)))?,
        system_files: map.files.iter().map(|f| f.system).collect(),
        lines: map.lines.clone(),
    })
}

fn write_dialect(w: &mut Writer, d: &Dialect) {
    let Dialect {
        c23,
        implicit_functions,
        implicit_int,
        conversions,
        gnu_inline,
        no_builtins,
        no_asm,
        no_typeof,
        no_inline,
        no_restrict,
        float_words,
        common,
        limited_range,
        fill_locals,
        instrument,
        entry,
        vla_bound,
        short_wchar,
        regparm,
        char_signed,
        ms_extensions,
        exceptions,
        file_assembly,
    } = *d;
    for b in [
        c23,
        implicit_functions,
        implicit_int,
        gnu_inline,
        no_builtins,
        no_asm,
        no_typeof,
        no_inline,
        no_restrict,
        float_words,
        common,
        limited_range,
        instrument,
        vla_bound,
        short_wchar,
        ms_extensions,
        exceptions,
        file_assembly,
        entry.fentry,
    ] {
        w.bool(b);
    }
    w.bytes.extend_from_slice(&conversions.key());
    w.uint(fill_locals.map_or(0, |b| 1 + u64::from(b)));
    w.uint(entry.before.into());
    w.uint(entry.after.into());
    w.u8(regparm);
    w.u8(maybe(char_signed));
}

fn read_dialect(r: &mut Reader) -> Read<Dialect> {
    let mut b = [false; 19];
    for b in &mut b {
        *b = r.bool().ok()?;
    }
    Some(Dialect {
        c23: b[0],
        implicit_functions: b[1],
        implicit_int: b[2],
        gnu_inline: b[3],
        no_builtins: b[4],
        no_asm: b[5],
        no_typeof: b[6],
        no_inline: b[7],
        no_restrict: b[8],
        float_words: b[9],
        common: b[10],
        limited_range: b[11],
        instrument: b[12],
        vla_bound: b[13],
        short_wchar: b[14],
        ms_extensions: b[15],
        exceptions: b[16],
        file_assembly: b[17],
        conversions: read_conversions(r)?,
        fill_locals: match r.uint().ok()? {
            0 => None,
            n => Some(u8::try_from(n - 1).ok()?),
        },
        entry: ryvex_ir::Entry {
            before: u16::try_from(r.uint().ok()?).ok()?,
            after: u16::try_from(r.uint().ok()?).ok()?,
            fentry: b[18],
        },
        regparm: r.u8().ok()?,
        char_signed: read_maybe(r)?,
    })
}

impl Preprocessed {
    /// The unit as bytes, for [`Preprocessed::from_bytes`]; `None` for one
    /// that has no such form (a file whose path is no text).
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        // What `lower` never reads: the header of another machine is said
        // where the unit was preprocessed.
        let Preprocessed { tokens, pragmas, map, target, conv: _, fp_contract, sanitize, dialect, foreign_header: _ } =
            self;
        if map.files.iter().any(|f| f.path.as_ref().is_some_and(|p| p.to_str().is_none())) {
            return None;
        }
        let mut w = Writer::new();
        w.str(&target.name());
        w.u8(place(&CONTRACTS, fp_contract));
        for checks in [sanitize.checks, sanitize.trap, sanitize.fatal] {
            w.uint(checks.0.into());
        }
        write_dialect(&mut w, dialect);
        write_map(&mut w, map);
        write_pragmas(&mut w, pragmas)?;
        write_tokens(&mut w, tokens);
        Some(w.bytes)
    }

    /// The unit whose bytes these are; `None` for those of no unit.
    pub fn from_bytes(bytes: &[u8]) -> Option<Preprocessed> {
        let r = &mut Reader::new(bytes);
        let target = Target::parse(&r.str().ok()?)?;
        let fp_contract = one_of(r, &CONTRACTS)?;
        let mut checks = || Some(Checks(u32::try_from(r.uint().ok()?).ok()?));
        let sanitize = Sanitize { checks: checks()?, trap: checks()?, fatal: checks()? };
        let dialect = read_dialect(r)?;
        let map = read_map(r)?;
        let pragmas = read_pragmas(r, &map)?;
        let tokens = read_tokens(r)?;
        // Every place is in a file of the map.
        let known = |loc: Loc| (loc.file as usize) < map.files.len();
        if !r.at_end() || !tokens.iter().all(|t| known(t.loc)) {
            return None;
        }
        let conv = abi::Conv::of(target)?;
        Some(Preprocessed { tokens, pragmas, map, target, conv, fp_contract, sanitize, dialect, foreign_header: None })
    }

    /// The target it was preprocessed for.
    pub fn target(&self) -> Target {
        self.target
    }
}

impl Options {
    /// What [`crate::optimize_unit`] reads of the options, as bytes.
    pub fn optimizer_to_bytes(&self) -> Vec<u8> {
        // The others are read before the unit is lowered. A new field is to
        // be put on one side or the other.
        let Options {
            include_dirs: _,
            quote_dirs: _,
            isystem_dirs: _,
            after_dirs: _,
            includes: _,
            macros: _,
            defines: _,
            undefines: _,
            system_include_dirs: _,
            arch,
            os,
            abi: _,
            opt,
            stack_protector,
            stack_guard,
            math_errno,
            builtins,
            strict_aliasing,
            wrapv,
            no_inline,
            no_sibling_calls,
            vectorize,
            small,
            merge_functions,
            fp_contract: _,
            sanitize: _,
            rounding_math: _,
            standard: _,
            gnu89_inline: _,
            exceptions: _,
            file_assembly: _,
            gnuc_version: _,
            common: _,
            limited_range: _,
            fill_locals: _,
            instrument: _,
            entry: _,
            short_wchar: _,
            regparm,
            char_signed: _,
            ms_extensions: _,
            position: _,
            implicit_functions: _,
            implicit_int: _,
            conversions: _,
            iso: _,
            trigraphs: _,
            assembler: _,
            comments: _,
        } = self;
        let mut w = Writer::new();
        w.str(&self.target().name());
        debug_assert_eq!((self.target().arch, self.target().os), (*arch, *os));
        w.u8(place(&LEVELS, opt));
        w.u8(place(&PROTECTORS, stack_protector));
        match stack_guard {
            None => w.u8(0),
            Some(StackGuard::Thread) => w.u8(1),
            Some(StackGuard::Global) => w.u8(2),
            Some(StackGuard::At(text)) => {
                w.u8(3);
                w.str(text);
            }
        }
        w.u8(maybe(*math_errno));
        for b in [builtins, strict_aliasing, wrapv, no_inline, no_sibling_calls, vectorize, small, merge_functions] {
            w.bool(*b);
        }
        w.u8(*regparm);
        w.bytes
    }

    /// The options that [`crate::optimize_unit`] reads as those the bytes
    /// are of; `None` for damaged bytes.
    pub fn optimizer_from_bytes(bytes: &[u8]) -> Option<Options> {
        let r = &mut Reader::new(bytes);
        let target = Target::parse(&r.str().ok()?)?;
        let opt = one_of(r, &LEVELS)?;
        let stack_protector = one_of(r, &PROTECTORS)?;
        let stack_guard = match r.u8().ok()? {
            0 => None,
            1 => Some(StackGuard::Thread),
            2 => Some(StackGuard::Global),
            3 => Some(StackGuard::At(r.str().ok()?)),
            _ => return None,
        };
        let math_errno = read_maybe(r)?;
        let mut b = [false; 8];
        for b in &mut b {
            *b = r.bool().ok()?;
        }
        let [builtins, strict_aliasing, wrapv, no_inline, no_sibling_calls, vectorize, small, merge_functions] = b;
        let regparm = r.u8().ok()?;
        r.at_end().then_some(Options {
            arch: target.arch,
            os: target.os,
            abi: target.abi,
            opt,
            stack_protector,
            stack_guard,
            math_errno,
            builtins,
            strict_aliasing,
            wrapv,
            no_inline,
            no_sibling_calls,
            vectorize,
            small,
            merge_functions,
            regparm,
            ..Options::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arch, Os, lower, optimize_unit, preprocess_unit_str};

    const SOURCE: &str = "#pragma pack(2)\nstruct s { char c; int i; };\n#pragma pack()\n\
        #pragma weak later = f\n#pragma GCC visibility push(hidden)\nextern int far;\n#pragma GCC visibility pop\n\
        #line 40 \"elsewhere.c\"\n#pragma GCC diagnostic ignored \"-Wint-conversion\"\n\
        asm(\".globl mark\");\n\
        static double g(double a, double b) {\n#pragma STDC FP_CONTRACT OFF\n  return a * b + 1; }\n\
        int f(struct s *p) { return p->i + far + (int) g(p->c, 2.5) + __LINE__; }\n\
        #define TWICE(x) ((x) + (x))\nconst char *name(void) { return __FILE__ \"\\n\"; }\nint t(int a) { return TWICE(a); }\n";

    /// A unit read back from its bytes is the same: the same bytes, the
    /// same key, the same module, for each target.
    #[test]
    fn a_unit_comes_back() {
        for name in ["x86_64-linux", "aarch64-linux", "i686-linux", "aarch64-macos", "x86_64-windows", "riscv64-linux"]
        {
            let target = Target::parse(name).unwrap();
            let mut options = Options { arch: target.arch, os: target.os, abi: target.abi, ..Options::default() };
            options.file_assembly = target == Target::new(Arch::X86_64, Os::Linux);
            options.opt = Level::O2;
            // What some have not: the assembly of a file, another name.
            let mut source = SOURCE.to_string();
            if !options.file_assembly {
                source = source.replace("asm(\".globl mark\");", "");
            }
            if !target.os.elf() {
                source = source.replace("#pragma weak later = f\n", "").replace("GCC visibility", "unknown");
            }
            let pre = preprocess_unit_str("a.c", &source, &options).unwrap();
            let bytes = pre.to_bytes().unwrap();
            let back = Preprocessed::from_bytes(&bytes).unwrap_or_else(|| panic!("{name}: not read back"));
            assert_eq!(back.to_bytes().unwrap(), bytes, "{name}");
            assert_eq!(back.key(), pre.key(), "{name}");
            let sent = options.optimizer_to_bytes();
            let there = Options::optimizer_from_bytes(&sent).unwrap();
            assert_eq!(there.optimizer_to_bytes(), sent, "{name}");
            let (mut a, mut b) = (lower(pre).unwrap(), lower(back).unwrap());
            optimize_unit(&mut a, &options).unwrap();
            optimize_unit(&mut b, &there).unwrap();
            assert_eq!(ryvex_ir::binary::module(&a.module), ryvex_ir::binary::module(&b.module), "{name}");
            assert_eq!((a.assembly, a.visibility), (b.assembly, b.visibility), "{name}");
        }
    }

    /// Bytes cut short or changed are read as another unit or as none,
    /// never with a panic.
    #[test]
    fn damaged_units_are_none() {
        let options = Options { file_assembly: true, ..Options::default() };
        let bytes = preprocess_unit_str("a.c", SOURCE, &options).unwrap().to_bytes().unwrap();
        for n in 0..bytes.len() {
            assert!(Preprocessed::from_bytes(&bytes[..n]).is_none(), "{n} bytes of {}", bytes.len());
            let mut other = bytes.clone();
            other[n] ^= 0x41;
            if let Some(p) = Preprocessed::from_bytes(&other) {
                let _ = p.key();
            }
        }
        assert!(Preprocessed::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
    }
}
