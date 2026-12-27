//! `ryvex abi`: how a C function's arguments and result are passed on each
//! target RYVEX compiles C for, and a check of it against clang.

mod check;
mod csrc;
mod explain;
mod lowering;

use explain::{Explained, Signature};
use ryvex_c::abi::Conv;
use ryvex_c::types::{IntKind, Type};
use ryvex_codegen::{Arch, Os, Target};
use std::path::PathBuf;
use std::process::ExitCode;

pub const USAGE: &str = "\
usage: ryvex abi [--target TARGET | --all-targets] [--check] [--va TYPE,...] [-I DIR] [-D NAME[=VALUE]]
                 (FILE.c | -e SOURCE) [FUNCTION]

Explains how the arguments and the result of a C function are passed on a target: for each, its C
type, its size and alignment, the class the convention gives it and where it travels (registers by
name, offsets on the stack, the address of a copy, a result in memory through a hidden pointer, an
aggregate split between registers and the stack). The classes are those ryvex-c compiles calls with;
a note says where RYVEX does not follow the C convention.

  FILE.c         the C source that declares the function (headers are read as ryvex cc reads them)
  -e SOURCE      the source on the command line instead:
                 -e 'struct p { double x, y; }; struct p f(struct p, long);'
  FUNCTION       the function to explain (default: each function the source itself names)
  --target T     x86_64, aarch64, riscv64, loongarch64, ppc64le, ppc64, mips64el, mips64, s390x,
                 sparc64, i686, riscv32, armv7 (Linux), ppc64-elfv1 (glibc's big-endian PowerPC64;
                 --check compares the lowerings only), x86_64-macos, aarch64-macos,
                 x86_64-windows, aarch64-windows, x86_64-freebsd, aarch64-freebsd, riscv64-freebsd
                 (the conventions of Linux; --check runs the functions on Linux)
                 (default: this machine)
  --all-targets  every target: a table, one row for each, one column for each argument
  --va TYPES     the types of the variable arguments of a function with `...`, separated by commas,
                 promoted as C does (float becomes double); --check passes `int, double` when none
                 are given
  --check        builds a caller and a callee, each by ryvex-c (-O0 and -O2) and by clang, in every
                 combination, and runs them: natively, under qemu for the other Linux targets, under
                 wine for Windows on x86-64 when it is installed. The programs of macOS (ld64.lld) and
                 of Windows on ARM64 (lld-link) are linked and never run here. On every target the
                 lowering of the function by clang (its LLVM IR) is compared with ryvex-c's classes.
                 The exit status is 1 when ryvex-c and clang disagree.";

/// The function a `--va` list is declared as, after the source.
const VA_PROBE: &str = "__ryvex_abi_variable_arguments";

/// Every target the C front-end has a convention for.
const ALL_TARGETS: [Target; 17] = [
    Target::new(Arch::X86_64, Os::Linux),
    Target::new(Arch::Aarch64, Os::Linux),
    Target::new(Arch::Riscv64, Os::Linux),
    Target::new(Arch::Loongarch64, Os::Linux),
    Target::new(Arch::Ppc64le, Os::Linux),
    Target::new(Arch::Ppc64, Os::Linux),
    Target::new(Arch::Mips64el, Os::Linux),
    Target::new(Arch::Mips64, Os::Linux),
    Target::new(Arch::S390x, Os::Linux),
    Target::new(Arch::Sparc64, Os::Linux),
    Target::new(Arch::I686, Os::Linux),
    Target::new(Arch::Riscv32, Os::Linux),
    Target::new(Arch::Armv7, Os::Linux),
    Target::new(Arch::X86_64, Os::Macos),
    Target::new(Arch::Aarch64, Os::Macos),
    Target::new(Arch::X86_64, Os::Windows),
    Target::new(Arch::Aarch64, Os::Windows),
];

/// Splits a list of types at the commas outside parentheses.
fn split_types(list: &str) -> Vec<String> {
    let (mut depth, mut current, mut out) = (0, String::new(), vec![]);
    for c in list.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    out.push(current);
    out.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()
}

/// The default argument promotions of C, and that of `_Float16` on the
/// targets of Apple where it is a `double` too.
fn promote(t: &Type, types: &ryvex_c::types::Types) -> Type {
    match t {
        Type::Half(false) if !types.half_varargs_double => t.clone(),
        Type::Half(_) | Type::Float => Type::Double(false),
        Type::Int(k, _, _) if *k < IntKind::Int => ryvex_c::types::INT,
        t => t.clone(),
    }
}

/// The functions a source names itself, in the order it first names them.
fn named_functions(unit: &ryvex_c::ast::Unit, text: &str) -> Vec<String> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found: Vec<(usize, String)> = unit
        .func_types
        .keys()
        .filter(|name| &***name != VA_PROBE)
        .filter_map(|name| {
            text.match_indices(&**name)
                .find(|(at, _)| {
                    let before = text[..*at].chars().next_back().is_none_or(|c| !ident(c));
                    let after = text[at + name.len()..].trim_start();
                    before && after.starts_with('(')
                })
                .map(|(at, _)| (at, name.to_string()))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, name)| name).collect()
}

/// The command line of `ryvex abi`.
struct Args {
    file: Option<PathBuf>,
    source: Option<String>,
    function: Option<String>,
    target: Option<Target>,
    all: bool,
    check: bool,
    va: Option<String>,
    include_dirs: Vec<PathBuf>,
    defines: Vec<String>,
}

fn arguments(args: Vec<String>) -> Result<Option<Args>, String> {
    let mut a = Args {
        file: None,
        source: None,
        function: None,
        target: None,
        all: false,
        check: false,
        va: None,
        include_dirs: vec![],
        defines: vec![],
    };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &str, joined: &str| -> Result<String, String> {
            if joined.is_empty() { it.next().ok_or_else(|| format!("{flag} needs a value")) } else { Ok(joined.into()) }
        };
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(None),
            "--target" => {
                let name = value("--target", "")?;
                let target = Target::parse(&name).ok_or_else(|| format!("unknown target {name}"))?;
                if Conv::of(target).is_none() {
                    return Err(format!("the C front-end has no calling convention for {}", target.name()));
                }
                a.target = Some(target);
            }
            "--all-targets" => a.all = true,
            "--check" => a.check = true,
            "--va" => a.va = Some(value("--va", "")?),
            "-e" => a.source = Some(value("-e", "")?),
            _ if arg.starts_with("-I") => a.include_dirs.push(PathBuf::from(value("-I", &arg[2..])?)),
            _ if arg.starts_with("-D") => a.defines.push(value("-D", &arg[2..])?),
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}\n{USAGE}")),
            _ if a.file.is_none() && a.source.is_none() => a.file = Some(PathBuf::from(arg)),
            _ if a.function.is_none() => a.function = Some(arg),
            _ => return Err(format!("one function at a time\n{USAGE}")),
        }
    }
    if a.all && a.target.is_some() {
        return Err("--target and --all-targets: one or the other".into());
    }
    if a.file.is_none() && a.source.is_none() {
        return Err(USAGE.into());
    }
    Ok(Some(a))
}

/// Whether a type holds a `_Complex` number by value.
fn holds_complex(t: &Type, types: &ryvex_c::types::Types) -> bool {
    match t.unqualified() {
        t if t.is_complex() => true,
        Type::Array(e, _) => holds_complex(e, types),
        Type::Record(id) => types.record(*id).fields.iter().any(|f| holds_complex(&f.ty, types)),
        _ => false,
    }
}

/// The signature of a function in a unit, with the variable arguments
/// given (or, for a check, `int` and `double`).
fn signature(unit: &ryvex_c::ast::Unit, name: &str, check: bool) -> Result<Signature, String> {
    let fty = unit.func_types.get(name).ok_or_else(|| format!("no function {name} is declared"))?;
    if !fty.prototyped {
        return Err(format!("{name} is declared without a prototype: its parameters are not known"));
    }
    if fty.conv != ryvex_ir::Conv::C {
        return Err(format!(
            "{name} has another convention than that of the target, which ryvex abi does not describe"
        ));
    }
    let mut extra: Vec<Type> = match unit.func_types.get(VA_PROBE) {
        Some(probe) => probe.params.iter().map(|t| promote(t, &unit.types)).collect(),
        None => vec![],
    };
    if !fty.variadic {
        extra.clear();
    } else if extra.is_empty() && check {
        extra = vec![ryvex_c::types::INT, Type::Double(false)];
    }
    if extra.iter().chain(&fty.params).chain([&fty.ret]).any(|t| holds_complex(t, &unit.types)) {
        return Err(format!("{name} takes or returns _Complex numbers, which ryvex abi does not describe"));
    }
    Ok(Signature {
        name: name.to_string(),
        ret: fty.ret.clone(),
        params: fty.params.clone(),
        variadic: fty.variadic,
        extra,
    })
}

pub fn command(args: Vec<String>) -> Result<ExitCode, String> {
    let Some(args) = arguments(args)? else {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    let (name, mut text) = match (&args.file, &args.source) {
        (Some(file), _) => {
            let bytes = std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            (file.display().to_string(), String::from_utf8_lossy(&bytes).into_owned())
        }
        (None, Some(source)) => ("<command line>".to_string(), source.clone()),
        (None, None) => return Err(USAGE.into()),
    };
    let own_text = text.clone();
    if let Some(va) = &args.va {
        let types = split_types(va);
        if types.is_empty() {
            return Err("--va needs at least one type".into());
        }
        text += &format!("\nvoid {VA_PROBE}({});\n", types.join(", "));
    }
    let host = Target::host().filter(|t| Conv::of(*t).is_some()).unwrap_or(Target::new(Arch::X86_64, Os::Linux));
    let targets: Vec<Target> = if args.all { ALL_TARGETS.to_vec() } else { vec![args.target.unwrap_or(host)] };
    // The source read for each target: its types follow the target.
    let mut units = vec![];
    for &target in &targets {
        let mut options = ryvex_c::Options::for_target(target, ryvex_c::Level::O0);
        options.include_dirs = args.include_dirs.clone();
        for d in &args.defines {
            options.define(d);
        }
        match ryvex_c::parse_str_unit(&name, args.file.clone(), &text, &options) {
            Ok(unit) => units.push((target, Ok(unit))),
            Err(diags) if !args.all => {
                eprintln!("{diags}");
                return Ok(ExitCode::from(1));
            }
            Err(diags) => {
                let first = diags.to_string().lines().next().unwrap_or("").to_string();
                units.push((target, Err(first)));
            }
        }
    }
    let Some(first) = units.iter().find_map(|(_, u)| u.as_ref().ok()) else {
        let (_, Err(e)) = &units[0] else { unreachable!() };
        return Err(format!("the source does not compile for any target: {e}"));
    };
    let functions = match &args.function {
        Some(f) => vec![f.clone()],
        None => named_functions(first, &own_text),
    };
    if functions.is_empty() {
        return Err(format!("{name} declares no function: name one (ryvex abi FILE.c FUNCTION)"));
    }
    let mut disagree = false;
    for (n, function) in functions.iter().enumerate() {
        if n > 0 {
            println!();
        }
        let mut rows: Vec<Explained> = vec![];
        let mut failures = vec![];
        let mut checks = vec![];
        for (target, unit) in &units {
            let unit = match unit {
                Ok(unit) => unit,
                Err(e) => {
                    failures.push(format!("{}: the source does not compile: {e}", target.name()));
                    continue;
                }
            };
            let sig = signature(unit, function, args.check)?;
            let explained = explain::explain(*target, &unit.types, &sig)
                .ok_or_else(|| format!("no C convention for {}", target.name()))?;
            if !args.all {
                print!("{}", explain::render(&explained, &sig.text(&unit.types)));
            } else if rows.is_empty() {
                println!("{}", sig.text(&unit.types));
            }
            if args.check {
                let report = check::check(*target, &unit.types, &sig, &explained.notes)?;
                disagree |= report.disagree;
                if args.all {
                    checks.push((target.name(), report.summary));
                } else {
                    print!("{}", report.text);
                }
            }
            rows.push(explained);
        }
        if args.all {
            print!("{}", explain::table(&rows));
            // Each note once, with the targets it is about.
            let mut notes: Vec<(&str, Vec<String>)> = vec![];
            for e in &rows {
                for note in &e.notes {
                    match notes.iter_mut().find(|(n, _)| n == note) {
                        Some((_, targets)) => targets.push(e.target.name()),
                        None => notes.push((note, vec![e.target.name()])),
                    }
                }
            }
            for (note, targets) in notes {
                println!("  note ({}): {note}", targets.join(", "));
            }
            for f in &failures {
                println!("  {f}");
            }
            if !checks.is_empty() {
                println!("check against clang:");
                let width = checks.iter().map(|c| c.0.len()).max().unwrap_or(0);
                for (target, summary) in checks {
                    println!("  {target:<width$}  {summary}");
                }
            }
        }
    }
    Ok(if disagree { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_of_types() {
        assert_eq!(split_types("int, double"), ["int", "double"]);
        assert_eq!(split_types("int (*)(int, long), struct p"), ["int (*)(int, long)", "struct p"]);
    }

    #[test]
    fn the_functions_a_source_names() {
        let text = "struct p { double x, y; };\nlong g(long);\nstruct p f(struct p a) { g(1); return a; }\n";
        let options = ryvex_c::Options::default();
        let unit = ryvex_c::parse_str_unit("t.c", None, text, &options).unwrap();
        assert_eq!(named_functions(&unit, text), ["g", "f"]);
    }
}
