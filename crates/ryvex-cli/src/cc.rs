//! `ryvex cc`: compiles a C file with RYVEX's own C front-end.

use ryvex_codegen::Arch;
use std::path::PathBuf;
use std::process::ExitCode;

pub const USAGE: &str = "\
usage: ryvex cc FILE.c [-o OUT] [-O0|-O1|-O2] [-c] [--target ARCH] [-I DIR] [-D NAME[=VALUE]] [-U NAME]

  -c               write a relocatable object (FILE.o) instead of an executable
  -o OUT           the output (default: a.out, or FILE.o with -c)
  --target ARCH    x86_64 (default on this host), aarch64, riscv64

A program that uses nothing from the C library becomes a static executable
written by RYVEX alone; one that uses it is linked by the system C compiler.";

pub fn command(args: Vec<String>) -> Result<ExitCode, String> {
    let mut opts = ryvex_c::Options::default();
    let mut file = None;
    let mut out = None;
    let mut object = false;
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
                let target = ryvex_codegen::Target::parse(&name).ok_or_else(|| format!("unknown target {name}"))?;
                if target.os != ryvex_codegen::Os::Linux {
                    return Err(format!("ryvex cc compiles for Linux targets, not for {} yet", target.name()));
                }
                opts.arch = target.arch;
                if opts.arch == Arch::Wasm32 {
                    return Err("ryvex cc compiles for x86_64, aarch64 and riscv64".into());
                }
            }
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
    let module = match ryvex_c::compile(&file, &opts) {
        Ok(m) => m,
        Err(diags) => {
            eprintln!("{diags}");
            return Ok(ExitCode::from(1));
        }
    };
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("a").to_string();
    let out = out.unwrap_or_else(|| PathBuf::from(if object { format!("{stem}.o") } else { "a.out".into() }));
    if object {
        let bytes = crate::targets::compile(&module, opts.arch, true).map_err(|e| e.0)?;
        std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    } else if ryvex_c::is_freestanding(&module) {
        // Nothing from the C library: RYVEX writes a static executable alone.
        let bytes = crate::targets::compile(&module, opts.arch, false).map_err(|e| e.0)?;
        std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
    } else {
        crate::ir::link_with_cc(&module, opts.arch, &out)?;
    }
    Ok(ExitCode::SUCCESS)
}
