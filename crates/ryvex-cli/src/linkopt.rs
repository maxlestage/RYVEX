//! The options of the binary optimizer (`ryvex_codegen::linkopt`) on
//! `ryvex ir build`, `ryvex ir bench` and `ryvex cc`: the static linker of
//! RYVEX optimizes the whole program before it lays it out.

use ryvex_codegen::linkopt::{Options, Order, Report};
use std::collections::HashMap;

pub const HELP: &str = "\
Binary optimizer (the static executables RYVEX links: Linux, every architecture):
  --link-opt       all of the three below: --gc-sections --icf --order callgraph
  --gc-sections    leave out the functions and data the entry does not reach
  --icf            fold identical functions (safe: not those whose address is taken)
  --order ORDER    lay the functions out in this order: input (as compiled), callgraph
                   (each after its first caller, from the entry), profile (run the
                   program in the interpreter first: what ran first, hottest first)
  --order-file FILE
                   a profile (lines of `COUNT NAME`) or a list of names (`NAME`), as
                   lld's --symbol-ordering-file
  --emit-relocs    keep in the executable its code and relocations as the linker got
                   them (section .ryvex.link, not loaded), for ryvex link-opt
  -Wl,OPT,...      the same options, as a C compiler passes them to its linker
                   (-Wl,--gc-sections,--icf=safe,--symbol-ordering-file=FILE)";

pub const USAGE: &str = "\
usage: ryvex link-opt IN -o OUT [--gc-sections] [--icf] [--order input|callgraph] [--order-file FILE]

Optimizes again an executable that RYVEX linked with --emit-relocs (ryvex ir
build or ryvex cc): from the code and relocations it kept, the whole program
is linked again, the functions and data the entry does not reach left out,
identical functions folded (not those whose address is taken), the functions
in the order of the call graph or of a profile. Without options: all three,
in the order of the call graph. OUT keeps what IN kept, for another time.
The executables of every Linux architecture are read (ELF64 and ELF32, both
byte orders).

  --order-file FILE  a profile (lines of `COUNT NAME`: what ran first, hottest
                     first) or a list of names (`NAME`), as lld's
                     --symbol-ordering-file";

/// What the options of a command ask of the linker.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub options: Options,
    /// Whether the order comes from a run of the program in the interpreter.
    pub profile: bool,
    /// Whether an option was given as RYVEX spells it (`--link-opt`,
    /// `--gc-sections`...), not only after `-Wl,` as a C compiler passes it
    /// to its linker.
    pub direct: bool,
    /// The options given after `-Wl,`, as they were (`-Wl,--gc-sections`):
    /// the system linker gets them where it links instead of RYVEX
    /// (`ryvex cc` as the C compiler of a build).
    pub wl: Vec<String>,
}

/// Removes the options of the binary optimizer from `args`; `None` when
/// there are none. The other options of a `-Wl,` list are given back in
/// one `-Wl,` list, for the system linker.
pub fn take(args: &mut Vec<String>) -> Result<Option<Request>, String> {
    let mut request = Request::default();
    let mut seen = false;
    let mut rest = vec![];
    let mut it = std::mem::take(args).into_iter();
    while let Some(a) = it.next() {
        let wl = a.starts_with("-Wl,");
        let parts: Vec<String> = match a.strip_prefix("-Wl,") {
            Some(list) => list.split(',').map(str::to_string).collect(),
            None => vec![a],
        };
        // Of a `-Wl,` list: what RYVEX takes, and what it gives back.
        let (mut taken, mut left) = (vec![], vec![]);
        let mut parts = parts.into_iter();
        while let Some(p) = parts.next() {
            let (flag, joined) = match p.split_once('=') {
                Some((f, v)) => (f.to_string(), Some(v.to_string())),
                None => (p.clone(), None),
            };
            let mut value = |what: &str, taken: &mut Vec<String>| -> Result<String, String> {
                match joined.clone() {
                    Some(v) => Ok(v),
                    None => match parts.next() {
                        Some(v) => {
                            taken.push(v.clone());
                            Ok(v)
                        }
                        None => it.next().ok_or_else(|| format!("{flag} needs {what}")),
                    },
                }
            };
            let known = matches!(
                flag.as_str(),
                "--link-opt"
                    | "--emit-relocs"
                    | "--gc-sections"
                    | "--no-gc-sections"
                    | "--icf"
                    | "--order"
                    | "--order-file"
                    | "--symbol-ordering-file"
            );
            if !known {
                // Not an option of the linker: given back as it was.
                if wl {
                    left.push(p);
                } else {
                    rest.push(p);
                }
                continue;
            }
            taken.push(p.clone());
            match flag.as_str() {
                "--link-opt" => {
                    request.options = Options { emit_relocs: request.options.emit_relocs, ..Options::all() }
                }
                "--emit-relocs" => request.options.emit_relocs = true,
                "--gc-sections" => request.options.gc = true,
                "--no-gc-sections" => request.options.gc = false,
                "--icf" => match joined.as_deref() {
                    None | Some("safe") | Some("all") => request.options.icf = true,
                    Some("none") => request.options.icf = false,
                    Some(other) => return Err(format!("--icf={other}: safe or none expected")),
                },
                "--order" => {
                    let v = value("input, callgraph or profile", &mut taken)?;
                    request.profile = false;
                    request.options.order = match v.as_str() {
                        "input" => Order::Input,
                        "callgraph" | "call-graph" => Order::CallGraph,
                        "profile" => {
                            request.profile = true;
                            Order::Input
                        }
                        _ => return Err(format!("--order {v}: input, callgraph or profile expected")),
                    };
                }
                _ => {
                    let path = value("a file", &mut taken)?;
                    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
                    request.options.order = Order::parse(&text).map_err(|e| format!("{path}: {e}"))?;
                    request.profile = false;
                }
            }
            seen = true;
            request.direct |= !wl;
        }
        if !taken.is_empty() && wl {
            request.wl.push(format!("-Wl,{}", taken.join(",")));
        }
        if !left.is_empty() {
            rest.push(format!("-Wl,{}", left.join(",")));
        }
    }
    *args = rest;
    Ok(seen.then_some(request))
}

/// `ryvex link-opt IN -o OUT [OPTIONS]`.
pub fn command(mut args: Vec<String>) -> Result<std::process::ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        println!("{USAGE}");
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let request = take(&mut args)?;
    let mut input = None;
    let mut out = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" => out = Some(it.next().ok_or("-o needs a file")?),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}\n{USAGE}")),
            _ if input.is_none() => input = Some(a),
            _ => return Err(format!("one executable at a time\n{USAGE}")),
        }
    }
    let (input, out) = match (input, out) {
        (Some(i), Some(o)) => (i, o),
        _ => return Err(USAGE.into()),
    };
    let options = match request {
        Some(r) if r.profile => {
            return Err("--order profile runs the program in the interpreter of the IR: use it with ryvex ir build \
                        or ryvex cc, or give the profile with --order-file"
                .into());
        }
        Some(r) => r.options,
        None => Options::all(),
    };
    let exe = std::fs::read(&input).map_err(|e| format!("cannot read {input}: {e}"))?;
    let (bytes, report) = ryvex_codegen::linkopt::relink(&exe, &options).map_err(|e| format!("{input}: {}", e.0))?;
    if std::fs::canonicalize(&out).ok().is_some_and(|o| std::fs::canonicalize(&input).ok() == Some(o)) {
        // Written beside, then moved over the input.
        let tmp = format!("{out}.ryvex-link-opt");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("cannot write {tmp}: {e}"))?;
        std::fs::rename(&tmp, &out).map_err(|e| format!("cannot write {out}: {e}"))?;
    } else {
        std::fs::write(&out, &bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
    print(&[report]);
    eprintln!("     ryvex wrote {out} ({} -> {} bytes)", exe.len(), bytes.len());
    Ok(std::process::ExitCode::SUCCESS)
}

/// How much each function of a module runs: the instructions the
/// interpreter executes in it, for `--order profile`. A run that does not
/// end within `fuel` instructions gives what it counted until then.
pub fn profile(m: &ryvex_ir::Module, layout: ryvex_ir::DataLayout, fuel: u64) -> Result<HashMap<String, u64>, String> {
    use std::cell::RefCell;
    use std::rc::Rc;
    let counts: Rc<RefCell<HashMap<usize, u64>>> = Rc::default();
    let mut it = ryvex_ir::interp::Interpreter::with_layout(m, layout).map_err(|e| e.message)?;
    it.fuel = fuel;
    let seen = counts.clone();
    it.trace = Some(Box::new(move |f, _, _, _, _| {
        *seen.borrow_mut().entry(f as *const ryvex_ir::Function as usize).or_insert(0) += 1;
    }));
    if let Err(e) = it.run("main", &[]) {
        eprintln!("     ryvex profile: the run stopped ({}); the order follows what it counted", e.message);
    }
    let counts = counts.borrow();
    Ok(m.functions
        .iter()
        .filter_map(|f| counts.get(&(f as *const ryvex_ir::Function as usize)).map(|&n| (f.name.clone(), n)))
        .collect())
}

/// The options of a request for a module: with `--order profile`, the
/// program is run in the interpreter first.
pub fn options_for(request: &Request, m: &ryvex_ir::Module, layout: ryvex_ir::DataLayout) -> Result<Options, String> {
    let mut options = request.options.clone();
    if request.profile {
        let main = m.function("main").ok_or("--order profile runs @main: the module has none")?;
        if !main.params.is_empty() {
            eprintln!("     ryvex profile: @main takes arguments; it runs with zeros");
        }
        options.order = Order::Profile(profile(m, layout, 2_000_000_000)?);
    }
    Ok(options)
}

/// Prints what the linker did.
pub fn print(reports: &[Report]) {
    for r in reports {
        eprintln!("     ryvex link-opt: {r}");
    }
}

/// Refuses the options where RYVEX does not link the executable itself.
pub fn refuse(request: &Option<Request>, why: &str) -> Result<(), String> {
    match request {
        Some(_) => Err(format!(
            "the binary optimizer (--link-opt, --gc-sections, --icf, --order, --emit-relocs) works on the \
             static executables RYVEX links for Linux: {why}"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_are_taken_from_the_arguments() {
        let mut a = args(&["x.ry-ir", "--link-opt", "-o", "out"]);
        let r = take(&mut a).unwrap().unwrap();
        assert_eq!(r.options, Options::all());
        assert_eq!(a, args(&["x.ry-ir", "-o", "out"]));
        let mut a = args(&["-Wl,--gc-sections,--icf=safe", "f.c", "--order", "profile"]);
        let r = take(&mut a).unwrap().unwrap();
        assert!(r.options.gc && r.options.icf && r.profile);
        assert_eq!(a, args(&["f.c"]));
        let mut a = args(&["--icf=all", "--order=callgraph", "--icf=none"]);
        let r = take(&mut a).unwrap().unwrap();
        assert!(!r.options.gc && !r.options.icf && r.options.order == Order::CallGraph);
        let mut a = args(&["f.c", "-O2"]);
        assert!(take(&mut a).unwrap().is_none());
        assert_eq!(a, args(&["f.c", "-O2"]));
        assert!(take(&mut args(&["--order", "random"])).is_err());
        assert!(take(&mut args(&["--order"])).is_err());
        assert!(take(&mut args(&["--icf=maybe"])).is_err());
        // Other options of the linker are given back.
        let mut a = args(&["-Wl,--gc-sections,-z,now", "-Wl,-O1"]);
        let r = take(&mut a).unwrap().unwrap();
        assert!(!r.direct && r.wl == args(&["-Wl,--gc-sections"]));
        assert_eq!(a, args(&["-Wl,-z,now", "-Wl,-O1"]));
    }
}
