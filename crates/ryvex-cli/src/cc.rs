//! `ryvex cc`: compiles a C file with RYVEX's own C front-end.

use ryvex_codegen::{Arch, Backend, Os, Target, ld64, pe};
use std::path::PathBuf;
use std::process::ExitCode;

pub const USAGE: &str = "\
usage: ryvex cc FILE.c [-o OUT] [-O0|-O1|-O2] [-c] [--target TARGET] [-I DIR] [-D NAME[=VALUE]] [-U NAME]
                       [--sysroot DIR] [--import NAME.dll:FUNCTION,...]

  -c               write a relocatable object (FILE.o, FILE.obj for Windows) instead of an executable
  -o OUT           the output (default: a.out, a.exe for Windows, or the object of FILE with -c)
  --target TARGET  x86_64 (default on this host), aarch64, riscv64: Linux;
                   aarch64-macos, x86_64-macos, x86_64-windows
  --sysroot DIR    the headers of the target's C library are in DIR/usr/include
  --import ...     Windows: the functions named are taken from that library

Linux: a program that uses nothing from the C library becomes a static
executable written by RYVEX alone; one that uses it is linked by the system
C compiler.
macOS: Mach-O objects; executables are linked with libSystem by ld64.lld.
Windows: COFF objects; executables (PE32+) are linked by RYVEX, the C library
imported from msvcrt.dll.
The headers of macOS and of Windows are not part of RYVEX: only <stddef.h>,
<stdint.h>, <stdarg.h> and the like are; -I or --sysroot give the others.";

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
fn compile_for(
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
        (Os::Windows, Arch::X86_64) => {
            let names: Vec<Vec<&str>> = imports.iter().map(|(_, f)| f.iter().map(String::as_str).collect()).collect();
            let libraries: Vec<pe::Dll> =
                imports.iter().zip(&names).map(|((name, _), functions)| pe::Dll { name, functions }).collect();
            ryvex_x64::win64::compile_c_executable(m, &libraries)
        }
        _ => Err(ryvex_codegen::Error(format!("ryvex cc does not compile for {} yet", target.name()))),
    }
}

pub fn command(args: Vec<String>) -> Result<ExitCode, String> {
    let mut opts = ryvex_c::Options::default();
    let mut file = None;
    let mut out = None;
    let mut object = false;
    let mut imports = vec![];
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
                    return Err("ryvex cc compiles for x86_64, aarch64 and riscv64".into());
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
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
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
        write(compile_for(&compiled, target, object, &imports).map_err(|e| e.0)?)?;
        if !object {
            executable();
        }
    } else if object {
        write(crate::targets::compile(module, opts.arch, true).map_err(|e| e.0)?)?;
    } else if ryvex_c::is_freestanding(module) {
        // Nothing from the C library: RYVEX writes a static executable alone.
        write(crate::targets::compile(module, opts.arch, false).map_err(|e| e.0)?)?;
        executable();
    } else {
        crate::ir::link_with_cc(module, opts.arch, &out)?;
    }
    Ok(ExitCode::SUCCESS)
}
