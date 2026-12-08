//! `ryvex ir`: RYVEX's own toolchain on files of the IR (`.ry-ir`): check,
//! interpret, run in the JIT, compile to executables and objects.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const HELP: &str = "\
ryvex ir: the RYVEX toolchain on files of the IR (.ry-ir)

  ryvex ir check FILE            parse and verify; print a summary
  ryvex ir print FILE            print the module as RYVEX reads it
  ryvex ir run FILE [ARG...]     run `main` in the reference interpreter
               [--trace]         print each instruction executed and its value
  ryvex ir jit FILE              compile `main` in memory and run it (x86-64 hosts)
  ryvex ir build FILE [OPTIONS]  compile to a static executable (or an object)
  ryvex ir lsp                   a language server for editors (stdin/stdout)

Options of build:
  --target ARCH    x86_64 (default on this host), aarch64, riscv64, wasm32
  -o PATH          output file (default: the file name without extension)
  --object         write a relocatable ELF object for a system linker
";

fn read(path: &str) -> Result<ryvex_ir::Module, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let m = ryvex_ir::parse::module(&text).map_err(|e| format!("{path}: {e}"))?;
    ryvex_ir::verify::module(&m).map_err(|e| format!("{path}: {e}"))?;
    Ok(m)
}

pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let sub = args.remove(0);
    if sub == "lsp" {
        crate::lsp::serve()?;
        return Ok(ExitCode::SUCCESS);
    }
    let file = if args.is_empty() { return Err(format!("ryvex ir {sub}: which file?")) } else { args.remove(0) };
    match sub.as_str() {
        "check" => {
            let m = read(&file)?;
            let insts: usize = m.functions.iter().map(|f| f.size()).sum();
            println!(
                "{file}: valid — {} functions, {} data objects, {insts} instructions",
                m.functions.len(),
                m.data.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        "print" => {
            print!("{}", read(&file)?);
            Ok(ExitCode::SUCCESS)
        }
        "run" => {
            let trace = args.iter().any(|a| a == "--trace");
            args.retain(|a| a != "--trace");
            let m = read(&file)?;
            let entry = m.function("main").ok_or("no function @main")?;
            let values: Vec<u64> = args
                .iter()
                .map(|a| a.parse::<i64>().map(|x| x as u64).map_err(|_| format!("{a} is not an integer")))
                .collect::<Result<_, _>>()?;
            if values.len() != entry.params.len() {
                return Err(format!("@main takes {} arguments", entry.params.len()));
            }
            let mut it = ryvex_ir::interp::Interpreter::new(&m).map_err(|e| e.message)?;
            it.fuel = 10_000_000_000;
            if trace {
                it.trace = Some(Box::new(|f, b, v, x, depth| {
                    let ty = f.value_type(v);
                    let shown = if ty.is_float() {
                        let x =
                            if ty == ryvex_ir::Type::F32 { f32::from_bits(x as u32) as f64 } else { f64::from_bits(x) };
                        format!("{x:?}")
                    } else {
                        format!("{} ({x:#x})", ty.sext(x))
                    };
                    let line = ryvex_ir::print::inst_line(f, v);
                    eprintln!(
                        "{:indent$}@{} {b}  {line}  => {shown}",
                        "",
                        f.name,
                        indent = 2 * depth.saturating_sub(1)
                    );
                }));
            }
            let out = it.run("main", &values).map_err(|e| e.message)?;
            use std::io::Write;
            std::io::stdout().write_all(&out.stdout).map_err(|e| e.to_string())?;
            std::io::stderr().write_all(&out.stderr).map_err(|e| e.to_string())?;
            Ok(ExitCode::from(out.code as u8))
        }
        "jit" => {
            let m = read(&file)?;
            let f = m.function("main").ok_or("no function @main")?;
            if !f.params.is_empty() || f.ret.is_some_and(|t| t.is_float()) {
                return Err("ryvex ir jit runs a @main without parameters that returns an integer or nothing".into());
            }
            let jit = ryvex_jit::Jit::new(&m).map_err(|e| e.0)?;
            // SAFETY: @main takes nothing and returns an integer in rax (or nothing).
            let main: extern "C" fn() -> i64 = unsafe { jit.get("main") }.ok_or("no @main")?;
            let code = main();
            Ok(ExitCode::from(if f.ret.is_some() { code as u8 } else { 0 }))
        }
        "build" => build(&file, args),
        other => Err(format!("unknown command \"ryvex ir {other}\" (ryvex ir help lists them)")),
    }
}

fn build(file: &str, mut args: Vec<String>) -> Result<ExitCode, String> {
    let mut arch = ryvex_codegen::Arch::host().unwrap_or(ryvex_codegen::Arch::X86_64);
    let mut out: Option<PathBuf> = None;
    let mut object = false;
    while !args.is_empty() {
        let a = args.remove(0);
        match a.as_str() {
            "--target" if !args.is_empty() => {
                let t = args.remove(0);
                arch = ryvex_codegen::Arch::from_name(&t).ok_or(format!("unknown target {t}"))?;
            }
            "-o" if !args.is_empty() => out = Some(PathBuf::from(args.remove(0))),
            "--object" => object = true,
            _ => return Err(format!("unknown option {a}")),
        }
    }
    let m = read(file)?;
    let stem = Path::new(file).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("out".into());
    let ext = match (arch, object) {
        (ryvex_codegen::Arch::Wasm32, _) => ".wasm",
        (_, true) => ".o",
        _ => "",
    };
    let out = out.unwrap_or_else(|| PathBuf::from(format!("{stem}{ext}")));
    let bytes = crate::targets::compile(&m, arch, object).map_err(|e| e.0)?;
    std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    if !object && arch != ryvex_codegen::Arch::Wasm32 {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
    }
    eprintln!("     ryvex wrote {} ({})", out.display(), arch.name());
    Ok(ExitCode::SUCCESS)
}
