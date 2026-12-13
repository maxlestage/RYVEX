//! `ryvex cc`: compiles a C file with RYVEX's own C front-end.

use crate::incremental::{Build, Incremental, Opening};
use ryvex_codegen::{Arch, Backend, Os, Target, ld64, pe};
use ryvex_ir::binary::{Reader, Writer};
use ryvex_ir::reuse;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const USAGE: &str = "\
usage: ryvex cc FILE.c... [-o OUT] [-O0|-O1|-O2] [-c] [--target TARGET] [-I DIR] [-D NAME[=VALUE]] [-U NAME]
                          [--sysroot DIR] [--import NAME.dll:FUNCTION,...] [--cache POLICY] [--explain]
       ryvex cc --print-headers DIR [--target TARGET]

  -c               write a relocatable object (FILE.o, FILE.obj for Windows) instead of an executable;
                   with several files, one object for each
  -o OUT           the output (default: a.out, a.exe for Windows, or the object of FILE with -c)
  --target TARGET  x86_64 (default on this host), aarch64, riscv64, loongarch64, ppc64le, ppc64 (ELFv2),
                   mips64el, mips64, s390x, sparc64, i686 (System V i386), riscv32 (ILP32D),
                   armv7 (AAPCS-VFP, hard float): Linux; aarch64-macos, x86_64-macos, x86_64-windows,
                   aarch64-windows
  --sysroot DIR    the headers of the target's C library are in DIR/usr/include, not those of RYVEX
  --import ...     Windows: the functions named are taken from that library
  --print-headers DIR
                   write the headers RYVEX has for the target in DIR, and nothing else
  --cache POLICY   what the build keeps for the next ones, instead of RYVEX_CACHE: ephemeral (the
                   default: nothing outlives the command), off, a lifetime of 7d at most (ttl=2h),
                   or session (until this terminal session ends)
  --explain        say what changed since the last build of the file (sources, options of the
                   preprocessor), which functions are compiled again and why, then what was
                   reused (RYVEX_EXPLAIN=1 asks it of every command)
  --link-opt, --gc-sections, --icf, --order ORDER, --order-file FILE, --emit-relocs, -Wl,...
                   the binary optimizer of RYVEX's static linker (ryvex cc --help)

Several C files make one program, linked by the C compiler of this system
(for its own architecture), or with -c one object each.

Incremental builds: with a lifetime or a session, the store of RYVEX_HOME
keeps what the front-end makes of each translation unit (under the key of
its preprocessed tokens and the target: an edit of a comment changes
nothing), the work of the optimizer on each function and the machine code
of each function (the ELF targets of 64 bits; the whole module for i686,
RISC-V 32, Windows and macOS). An edit of one function compiles that
function again (and those it is inlined into); every object and executable
is the same, byte for byte, as a clean build. `ryvex clean` destroys the
store.

Linux: the headers are those of the system's C library (the host's where the
target has none installed). A program that uses nothing from it becomes a
static executable written by RYVEX alone; one that uses it is linked by the
system C compiler, for the architecture of the host only: for another, -c
gives the object to link with the C library of the target. `long double` is
the `double` of the machine on every target.
macOS: Mach-O objects; executables are linked with libSystem by ld64.lld.
Windows (x86-64 and ARM64): COFF objects; executables (PE32+) are linked by
RYVEX, the C library imported from msvcrt.dll.
The headers of the C library of macOS and of Windows are part of RYVEX:
those of C17 (<stdio.h>, <stdlib.h>, <string.h>, <math.h>, <setjmp.h>,
<wchar.h>...) but <complex.h>, <stdatomic.h>, <threads.h> and <uchar.h>, and
none of the system itself (<windows.h>, <unistd.h>). For Windows they
declare what msvcrt.dll has and define the functions of C99 it lacks that C
can express (snprintf, strtoll, round, log2...); fma, erf, lgamma, tgamma
and vscanf are missing, and its printf does not read %zu or %lld on old
versions of Windows (%Iu and %I64d are read by all).";

/// `NAME.dll:f,g`: a library and the functions a program takes from it.
fn import(spec: &str) -> Result<(String, Vec<String>), String> {
    let (dll, functions) =
        spec.split_once(':').ok_or_else(|| format!("--import {spec}: NAME.dll:FUNCTION,... expected"))?;
    let functions: Vec<String> = functions.split(',').filter(|f| !f.is_empty()).map(str::to_string).collect();
    if dll.is_empty() || functions.is_empty() {
        return Err(format!("--import {spec}: NAME.dll:FUNCTION,... expected"));
    }
    Ok((dll.to_string(), functions))
}

/// The object or the executable of a C module for macOS or Windows.
pub(crate) fn compile_for(
    c: &ryvex_c::Compiled,
    target: Target,
    object: bool,
    imports: &[(String, Vec<String>)],
) -> ryvex_codegen::Result<Vec<u8>> {
    let m = &c.module;
    if !object && m.function("main").is_none() {
        return Err(ryvex_codegen::Error("no main function".into()));
    }
    match (target.os, target.arch) {
        (Os::Macos, Arch::Aarch64 | Arch::X86_64) => {
            let obj = if target.arch == Arch::Aarch64 {
                // Which arguments of a call are variable is not in the IR.
                let mut variadic = ryvex_a64::darwin::Variadic::new();
                for (name, named) in &c.variadic {
                    variadic.add(name, *named);
                }
                ryvex_a64::darwin::compile(m, &variadic)?
            } else {
                ryvex_x64::X64.compile_for(m, Os::Macos)?
            };
            let bytes = ryvex_codegen::write_object(&obj)?;
            if object { Ok(bytes) } else { ld64::link_executable(target.arch, &[bytes]) }
        }
        (Os::Windows, Arch::X86_64) if object => {
            ryvex_codegen::write_object(&ryvex_x64::X64.compile_for(m, Os::Windows)?)
        }
        (Os::Windows, Arch::Aarch64) if object => {
            ryvex_codegen::write_object(&ryvex_a64::windows::compile(m, &ryvex_a64::windows::variadic())?)
        }
        (Os::Windows, Arch::X86_64 | Arch::Aarch64) => {
            let names: Vec<Vec<&str>> = imports.iter().map(|(_, f)| f.iter().map(String::as_str).collect()).collect();
            let libraries: Vec<pe::Dll> =
                imports.iter().zip(&names).map(|((name, _), functions)| pe::Dll { name, functions }).collect();
            if target.arch == Arch::Aarch64 {
                ryvex_a64::windows::compile_c_executable(m, &libraries)
            } else {
                ryvex_x64::win64::compile_c_executable(m, &libraries)
            }
        }
        _ => Err(ryvex_codegen::Error(format!("ryvex cc does not compile for {} yet", target.name()))),
    }
}

/// Writes the headers RYVEX has for a system in a directory: those any C
/// compiler needs for it, which another compiler can read too.
fn print_headers(dir: &std::path::Path, os: Os) -> Result<(), String> {
    for (name, text) in ryvex_c::builtin_headers(os) {
        let path = dir.join(name);
        let written = std::fs::create_dir_all(path.parent().unwrap_or(dir)).and_then(|()| std::fs::write(&path, text));
        written.map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    let link = crate::linkopt::take(&mut args)?;
    let explain = crate::incremental::take_explain(&mut args);
    let policy = crate::incremental::take_policy(&mut args)?;
    let mut opts = ryvex_c::Options::default();
    let mut files = vec![];
    let mut out = None;
    let mut object = false;
    let mut imports = vec![];
    let mut headers = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str, joined: &str| -> Result<String, String> {
            if joined.is_empty() { it.next().ok_or_else(|| format!("{flag} needs a value")) } else { Ok(joined.into()) }
        };
        match a.as_str() {
            "-O0" => opts.opt = ryvex_opt::Level::O0,
            "-O1" => opts.opt = ryvex_opt::Level::O1,
            "-O2" | "-O" | "-O3" => opts.opt = ryvex_opt::Level::O2,
            "-c" => object = true,
            "-o" => out = Some(PathBuf::from(value("-o", "")?)),
            "--target" => {
                let name = value("--target", "")?;
                let target = Target::parse(&name).ok_or_else(|| format!("unknown target {name}"))?;
                (opts.arch, opts.os) = (target.arch, target.os);
                if opts.arch == Arch::Wasm32 {
                    return Err("ryvex cc compiles for x86_64, aarch64, riscv64, loongarch64, ppc64le, ppc64, \
                                mips64el, mips64, s390x, sparc64, i686, riscv32 and armv7"
                        .into());
                }
                if ryvex_c::abi::Conv::of(target).is_none() && target.os != Os::Linux {
                    return Err(format!("ryvex cc does not compile for {} yet", target.name()));
                }
            }
            "--sysroot" => {
                let dir = PathBuf::from(value("--sysroot", "")?);
                opts.system_include_dirs = Some(vec![dir.join("usr/include")]);
            }
            "--import" => imports.push(import(&value("--import", "")?)?),
            "--print-headers" => headers = Some(PathBuf::from(value("--print-headers", "")?)),
            "-h" | "--help" | "help" => {
                println!("{USAGE}\n\n{}", crate::linkopt::HELP);
                return Ok(ExitCode::SUCCESS);
            }
            _ if a.starts_with("-I") => opts.include_dirs.push(PathBuf::from(value("-I", &a[2..])?)),
            _ if a.starts_with("-D") => opts.define(&value("-D", &a[2..])?),
            _ if a.starts_with("-U") => opts.undefines.push(value("-U", &a[2..])?),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}\n{USAGE}")),
            _ => files.push(PathBuf::from(a)),
        }
    }
    if let Some(dir) = headers {
        return print_headers(&dir, opts.os).map(|()| ExitCode::SUCCESS);
    }
    if files.is_empty() {
        return Err(USAGE.into());
    }
    let target = opts.target();
    if !imports.is_empty() && (target.os != Os::Windows || object) {
        return Err("--import is for the executables of Windows".into());
    }
    if files.len() > 1 {
        if object && out.is_some() {
            return Err("-o names one object: with -c, one C file (each of several gets FILE.o)".into());
        }
        if !object {
            crate::linkopt::refuse(&link, "the C files of a program are linked by the system C compiler")?;
            if target.os != Os::Linux || Some(opts.arch) != Arch::host() || Os::host() != Some(Os::Linux) {
                return Err(format!(
                    "several C files are linked by the C compiler of this system, for its own architecture: \
                     for {}, compile each with -c and link the objects",
                    target.name()
                ));
            }
        }
    }
    let last = files.len() - 1;
    // The objects of a program of several files, linked at the end.
    let mut objects = vec![];
    for (i, file) in files.iter().enumerate() {
        let name = file.display().to_string();
        let build = Build { tool: "cc", file: &name, target, level: opts.opt };
        let opening = Opening { explain, summary: false, sweep: i == last };
        let mut incremental = Incremental::open(build, policy, opening);
        let mut said = vec![];
        let (mut compiled, key) = match front_end(file, &opts, &mut incremental, &mut said) {
            Ok(c) => c,
            Err(diags) => {
                eprintln!("{diags}");
                return Ok(ExitCode::from(1));
            }
        };
        if let Some(key) = &key {
            incremental.unit(&[key]);
        }
        incremental.predict(&compiled.module);
        for line in said {
            eprintln!("  {line}");
        }
        optimize(&mut compiled, key.as_deref(), &opts, &mut incremental);
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("a").to_string();
        if files.len() > 1 && !object {
            objects.push(object_of(&compiled, target, &incremental)?);
        } else {
            let default = match (object, target.os) {
                (true, Os::Windows) => format!("{stem}.obj"),
                (true, _) => format!("{stem}.o"),
                (false, Os::Windows) => "a.exe".into(),
                (false, _) => "a.out".into(),
            };
            let out = out.clone().unwrap_or_else(|| PathBuf::from(default));
            let unit = Unit { file, compiled: &compiled, target, object, imports: &imports, link: &link };
            unit.write(&out, &incremental)?;
        }
        incremental.finish();
    }
    if !objects.is_empty() {
        let out = out.unwrap_or_else(|| PathBuf::from("a.out"));
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        crate::ir::link_objects(&objects, &cc, &["-no-pie", "-lm"], &out)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// The cache of the front-end: the module (before the optimizer) and the
/// table of variable arguments of a unit, under the key of its preprocessed
/// tokens ([`ryvex_c::Preprocessed::key`]).
const FRONT_END: &str = "c-front-end";

/// What `--explain` compares from one build of a file to the next: the
/// options of the preprocessor, and the files it read.
const SOURCES: &str = "c-sources";

/// Preprocesses a C file (always: it reads the headers, whose edits change
/// the unit) and parses and lowers it, unless an earlier build kept the
/// module of the same preprocessed unit for the same target. With
/// `--explain`, `said` gets what changed in the sources since the last
/// build.
fn front_end(
    file: &Path,
    opts: &ryvex_c::Options,
    incremental: &mut Incremental,
    said: &mut Vec<String>,
) -> Result<(ryvex_c::Compiled, Option<Vec<u8>>), ryvex_c::Diagnostics> {
    let pre = ryvex_c::preprocess_unit(file, opts)?;
    if incremental.keeps() || incremental.explains() {
        let now = Sources::of(&pre, opts);
        if incremental.explains() {
            let last = incremental.record(SOURCES).and_then(|b| Sources::from_bytes(&b));
            said.extend(now.changes(last.as_ref()));
        }
        incremental.keep_record(SOURCES, &now.to_bytes());
    }
    if !incremental.keeps() {
        return Ok((ryvex_c::lower(pre)?, None));
    }
    // The tokens are hashed once: the keys of the unit hold their digest.
    let key = reuse::key(&[&pre.key()]).into_bytes();
    if let Some(bytes) = incremental.kept(FRONT_END, &[&key])
        && let Some(compiled) = decode_unit(&bytes)
    {
        incremental.front_end(true);
        return Ok((compiled, Some(key)));
    }
    let compiled = ryvex_c::lower(pre)?;
    incremental.keep(FRONT_END, &[&key], &encode_unit(&compiled), &file.display().to_string());
    incremental.front_end(false);
    Ok((compiled, Some(key)))
}

/// What the optimizer made of the module of a unit: kept whole under the
/// key of the unit and the level (the target is in the key), the module
/// that the optimizer gets being the module the front-end makes of that
/// unit for that target. A unit that did not change is not optimized
/// again; one that did is optimized with the work kept of each function.
const OPTIMIZED: &str = "c-optimized";

fn optimize(c: &mut ryvex_c::Compiled, key: Option<&[u8]>, opts: &ryvex_c::Options, incremental: &mut Incremental) {
    let level = [opts.opt as u8];
    if let Some(key) = key
        && let Some(bytes) = incremental.kept(OPTIMIZED, &[key, &level])
        && let Some(optimized) = decode_unit(&bytes)
    {
        *c = optimized;
        incremental.optimized_whole();
        return;
    }
    incremental.run(|| ryvex_c::optimize_unit(c, opts));
    if let Some(key) = key {
        incremental.keep(OPTIMIZED, &[key, &level], &encode_unit(c), &format!("{:?}", opts.opt));
    }
}

fn encode_unit(c: &ryvex_c::Compiled) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&ryvex_ir::binary::module(&c.module));
    w.uint(c.variadic.len() as u64);
    for (name, named) in &c.variadic {
        w.str(name);
        w.uint(*named as u64);
    }
    w.bytes
}

fn decode_unit(bytes: &[u8]) -> Option<ryvex_c::Compiled> {
    let r = &mut Reader::new(bytes);
    let module = ryvex_ir::binary::read_module(r.raw().ok()?).ok()?;
    let n = r.count().ok()?;
    let mut variadic = Vec::with_capacity(n);
    for _ in 0..n {
        variadic.push((r.str().ok()?, r.uint().ok()? as usize));
    }
    r.at_end().then_some(ryvex_c::Compiled { module, variadic })
}

/// The options of the preprocessor and the files it read for a unit, by
/// the hash of their text.
struct Sources {
    options: String,
    files: Vec<(String, String)>,
}

impl Sources {
    fn of(pre: &ryvex_c::Preprocessed, opts: &ryvex_c::Options) -> Sources {
        let mut options = vec![];
        for (k, v) in &opts.defines {
            options.push(match v {
                Some(v) => format!("-D{k}={v}"),
                None => format!("-D{k}"),
            });
        }
        options.extend(opts.undefines.iter().map(|u| format!("-U{u}")));
        options.extend(opts.include_dirs.iter().map(|d| format!("-I{}", d.display())));
        for d in opts.system_include_dirs.iter().flatten() {
            options.push(format!("--sysroot {}", d.display()));
        }
        let files = pre.sources().map(|(name, text)| (name.to_string(), reuse::key(&[text.as_bytes()]))).collect();
        Sources { options: options.join(" "), files }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(&self.options);
        w.uint(self.files.len() as u64);
        for (name, hash) in &self.files {
            w.str(name);
            w.str(hash);
        }
        w.bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Sources> {
        let r = &mut Reader::new(bytes);
        let options = r.str().ok()?;
        let n = r.count().ok()?;
        let mut files = Vec::with_capacity(n);
        for _ in 0..n {
            files.push((r.str().ok()?, r.str().ok()?));
        }
        r.at_end().then_some(Sources { options, files })
    }

    /// What changed since the last build, in lines for `--explain`.
    fn changes(&self, last: Option<&Sources>) -> Vec<String> {
        let Some(last) = last else { return vec![] };
        let mut out = vec![];
        if self.options != last.options {
            let show = |s: &str| if s.is_empty() { "none".to_string() } else { s.to_string() };
            out.push(format!(
                "options of the preprocessor changed: {} (were {})",
                show(&self.options),
                show(&last.options)
            ));
        }
        let before: BTreeMap<&str, &str> = last.files.iter().map(|(n, h)| (n.as_str(), h.as_str())).collect();
        let now: BTreeMap<&str, &str> = self.files.iter().map(|(n, h)| (n.as_str(), h.as_str())).collect();
        let edited: Vec<&str> =
            now.iter().filter(|(n, h)| before.get(*n).is_some_and(|b| b != *h)).map(|(n, _)| *n).collect();
        let read: Vec<&str> = now.keys().filter(|n| !before.contains_key(*n)).copied().collect();
        let unread: Vec<&str> = before.keys().filter(|n| !now.contains_key(*n)).copied().collect();
        for (what, list) in [("edited", edited), ("read now, not before", read), ("no longer read", unread)] {
            if !list.is_empty() {
                out.push(format!("sources {what} since the last build: {}", list.join(", ")));
            }
        }
        if out.is_empty() {
            out.push("the sources and the options of the preprocessor are those of the last build".into());
        }
        out
    }
}

/// The object of one unit of a program of several files, for the system
/// C compiler to link.
fn object_of(c: &ryvex_c::Compiled, target: Target, incremental: &Incremental) -> Result<Vec<u8>, String> {
    let m = &c.module;
    if crate::incremental::per_function(target) {
        incremental.run(|| crate::targets::compile(m, target.arch, true)).map_err(|e| e.0)
    } else {
        incremental.whole(m, b"cc object=true", || crate::targets::compile(m, target.arch, true).map_err(|e| e.0))
    }
}

/// One C file compiled, and what to make of it.
struct Unit<'a> {
    file: &'a Path,
    compiled: &'a ryvex_c::Compiled,
    target: Target,
    object: bool,
    imports: &'a [(String, Vec<String>)],
    link: &'a Option<crate::linkopt::Request>,
}

impl Unit<'_> {
    /// Writes the object or the executable.
    fn write(&self, out: &Path, incremental: &Incremental) -> Result<(), String> {
        let (compiled, target, object, link) = (self.compiled, self.target, self.object, self.link);
        let module = &compiled.module;
        let arch = target.arch;
        let write =
            |bytes: Vec<u8>| std::fs::write(out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()));
        let executable = || {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o755));
        };
        // What else than the module the output of a backend that works
        // module by module depends on.
        let mut options = format!("cc object={object}");
        if target.os != Os::Linux {
            for (name, named) in &compiled.variadic {
                options.push_str(&format!(" {name}:{named}"));
            }
            for (dll, functions) in self.imports {
                options.push_str(&format!(" import {dll}:{}", functions.join(",")));
            }
        }
        let options = options.as_bytes();
        if target.os != Os::Linux {
            crate::linkopt::refuse(link, &format!("{} executables are not linked that way", target.name()))?;
            let bytes = incremental
                .whole(module, options, || compile_for(compiled, target, object, self.imports).map_err(|e| e.0))?;
            write(bytes)?;
            if !object {
                executable();
            }
        } else if object {
            crate::linkopt::refuse(link, "-c writes an object for another linker")?;
            write(object_of(compiled, target, incremental)?)?;
        } else if ryvex_c::is_freestanding(module) {
            // Nothing from the C library: RYVEX writes a static executable alone.
            let per_function = crate::incremental::per_function(target);
            let compile = || crate::targets::compile(module, arch, false).map_err(|e| e.0);
            let bytes = match link {
                Some(request) => {
                    // The module is optimized already: as the backend gets it.
                    // What a backend that works module by module makes whole
                    // is kept without the options of the linker: built again.
                    let options = crate::linkopt::options_for(request, module, arch.data_layout())?;
                    let compile = || if per_function { incremental.run(compile) } else { compile() };
                    let (bytes, reports) = ryvex_codegen::linkopt::with(options, compile);
                    crate::linkopt::print(&reports);
                    bytes?
                }
                None if per_function => incremental.run(compile)?,
                None => incremental.whole(module, options, compile)?,
            };
            write(bytes)?;
            executable();
        } else if link.is_some() {
            crate::linkopt::refuse(
                link,
                &format!("{} uses the C library: it is linked by the system C compiler", self.file.display()),
            )?;
        } else if Some(arch) != Arch::host() {
            // No C library of another architecture to link with.
            let needs = ryvex_c::external_symbols(module);
            let rt = ryvex_codegen::runtime::module();
            let needs: Vec<&str> =
                needs.iter().map(String::as_str).filter(|s| rt.function(s).is_none()).take(4).collect();
            return Err(format!(
                "{} uses the C library ({}): this host links executables for its own architecture only; \
                 compile with -c and link the object with the C library of {}",
                self.file.display(),
                needs.join(", "),
                arch.name()
            ));
        } else {
            incremental.run(|| crate::ir::link_with_cc(module, arch, out, "-c"))?;
        }
        Ok(())
    }
}
