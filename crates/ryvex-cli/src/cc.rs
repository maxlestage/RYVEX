//! `ryvex cc`: compiles a C file with RYVEX's own C front-end.

use ryvex_codegen::{Arch, Backend, Os, Target, ld64, pe};
use std::path::PathBuf;
use std::process::ExitCode;

pub const USAGE: &str = "\
usage: ryvex cc FILE.c [-o OUT] [-O0|-O1|-O2] [-c] [--target TARGET] [-I DIR] [-D NAME[=VALUE]] [-U NAME]
                       [--sysroot DIR] [--import NAME.dll:FUNCTION,...]
       ryvex cc --print-headers DIR [--target TARGET]

  -c               write a relocatable object (FILE.o, FILE.obj for Windows) instead of an executable
  -o OUT           the output (default: a.out, a.exe for Windows, or the object of FILE with -c)
  --target TARGET  x86_64 (default on this host), aarch64, riscv64, loongarch64, ppc64le, ppc64 (ELFv2),
                   mips64el, mips64, s390x, sparc64, i686 (System V i386), riscv32 (ILP32D),
                   armv7 (AAPCS-VFP, hard float): Linux; aarch64-macos, x86_64-macos, x86_64-windows,
                   aarch64-windows
  --sysroot DIR    the headers of the target's C library are in DIR/usr/include, not those of RYVEX
  --import ...     Windows: the functions named are taken from that library
  --print-headers DIR
                   write the headers RYVEX has for the target in DIR, and nothing else
  --link-opt, --gc-sections, --icf, --order ORDER, --order-file FILE, --emit-relocs, -Wl,...
                   the binary optimizer of RYVEX's static linker (ryvex cc --help)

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
    let mut opts = ryvex_c::Options::default();
    let mut file = None;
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
            _ if file.is_none() => file = Some(PathBuf::from(a)),
            _ => return Err(format!("one C file at a time\n{USAGE}")),
        }
    }
    if let Some(dir) = headers {
        return print_headers(&dir, opts.os).map(|()| ExitCode::SUCCESS);
    }
    let file = file.ok_or(USAGE)?;
    let target = opts.target();
    if !imports.is_empty() && (target.os != Os::Windows || object) {
        return Err("--import is for the executables of Windows".into());
    }
    let compiled = match ryvex_c::compile_unit(&file, &opts) {
        Ok(c) => c,
        Err(diags) => {
            eprintln!("{diags}");
            return Ok(ExitCode::from(1));
        }
    };
    let module = &compiled.module;
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("a").to_string();
    let default = match (object, target.os) {
        (true, Os::Windows) => format!("{stem}.obj"),
        (true, _) => format!("{stem}.o"),
        (false, Os::Windows) => "a.exe".into(),
        (false, _) => "a.out".into(),
    };
    let out = out.unwrap_or_else(|| PathBuf::from(default));
    let write =
        |bytes: Vec<u8>| std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()));
    let executable = || {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
    };
    if target.os != Os::Linux {
        crate::linkopt::refuse(&link, &format!("{} executables are not linked that way", target.name()))?;
        write(compile_for(&compiled, target, object, &imports).map_err(|e| e.0)?)?;
        if !object {
            executable();
        }
    } else if object {
        crate::linkopt::refuse(&link, "-c writes an object for another linker")?;
        write(crate::targets::compile(module, opts.arch, true).map_err(|e| e.0)?)?;
    } else if ryvex_c::is_freestanding(module) {
        // Nothing from the C library: RYVEX writes a static executable alone.
        let compile = || crate::targets::compile(module, opts.arch, false).map_err(|e| e.0);
        let bytes = match &link {
            Some(request) => {
                // The module is optimized already: as the backend gets it.
                let options = crate::linkopt::options_for(request, module, opts.arch.data_layout())?;
                let (bytes, reports) = ryvex_codegen::linkopt::with(options, compile);
                crate::linkopt::print(&reports);
                bytes?
            }
            None => compile()?,
        };
        write(bytes)?;
        executable();
    } else if link.is_some() {
        crate::linkopt::refuse(
            &link,
            &format!("{} uses the C library: it is linked by the system C compiler", file.display()),
        )?;
    } else if Some(opts.arch) != Arch::host() {
        // No C library of another architecture to link with.
        let needs = ryvex_c::external_symbols(module);
        let rt = ryvex_codegen::runtime::module();
        let needs: Vec<&str> = needs.iter().map(String::as_str).filter(|s| rt.function(s).is_none()).take(4).collect();
        return Err(format!(
            "{} uses the C library ({}): this host links executables for its own architecture only; \
             compile with -c and link the object with the C library of {}",
            file.display(),
            needs.join(", "),
            opts.arch.name()
        ));
    } else {
        crate::ir::link_with_cc(module, opts.arch, &out, "-c")?;
    }
    Ok(ExitCode::SUCCESS)
}
