//! `ryvex ir build FILE.ll --compiler llvm`: the object by the clang of this
//! machine (or its llc), linked as RYVEX links the same module. Nothing of it
//! goes through the caches of RYVEX, and the options only RYVEX has are
//! refused.

use crate::compiler::Origin;
use crate::driver::{self, Output};
use crate::ir::Runtime;
use crate::tools::{self, Tool};
use ryvex_codegen::pic::Model;
use ryvex_codegen::{Arch, Os, Target};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// What the text of a module says, without reading its instructions: LLVM
/// may read what RYVEX refuses.
struct Module {
    triple: Option<String>,
    runtime: Runtime,
    model: Model,
    lines: bool,
    main: bool,
}

/// The name after the first `@` of a line, `@name` or `@"name"`.
fn symbol(line: &str) -> Option<&str> {
    let rest = &line[line.find('@')? + 1..];
    match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next(),
        None => rest.split(|c: char| !(c.is_ascii_alphanumeric() || "$._-".contains(c))).next(),
    }
}

fn scan(text: &str) -> Module {
    let mut m = Module { triple: None, runtime: Runtime::default(), model: Model::Static, lines: false, main: false };
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("target triple = \"") {
            m.triple = t.split('"').next().map(str::to_string);
        } else if line.starts_with("declare ") || line.starts_with('@') && line.contains(" = external ") {
            if let Some(name) = symbol(line) {
                m.runtime.outside(name);
            }
        } else if line.starts_with("define ") {
            m.main |= symbol(line) == Some("main");
        } else if line.starts_with('!') {
            if line.contains("!\"PIE Level\"") {
                m.model = Model::Pie;
            } else if line.contains("!\"PIC Level\"") && m.model == Model::Static {
                m.model = Model::Pic;
            }
            m.lines |= line.contains("!DICompileUnit(");
        }
        if !line.starts_with(['!', '@', ';']) && [" swiftcc ", " swifttailcc "].iter().any(|c| line.contains(c)) {
            m.runtime.swift = true;
        }
    }
    m
}

struct Options {
    level: String,
    object: bool,
    debug: bool,
    out: Option<PathBuf>,
    target: Option<Target>,
    model: Option<Model>,
    output: Output,
    mingw: Option<PathBuf>,
}

fn parse(file: &str, args: Vec<String>, origin: Origin) -> Result<Options, String> {
    let mut o = Options {
        level: "-O2".into(),
        object: false,
        debug: false,
        out: None,
        target: None,
        model: None,
        output: Output::Executable,
        mingw: None,
    };
    let mut args = args.into_iter();
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "-O0" | "-O1" | "-O2" => o.level = a,
            "--object" => o.object = true,
            "-g" => o.debug = true,
            "-o" => o.out = Some(value()?.into()),
            "--target" => {
                let name = value()?;
                o.target = Some(Target::parse(&name).ok_or(format!("unknown target {name}"))?);
            }
            "--mingw" => o.mingw = Some(value()?.into()),
            _ if a.starts_with("--mingw=") => o.mingw = Some(a["--mingw=".len()..].into()),
            "-fPIC" | "-fpic" => o.model = Some(Model::Pic),
            "-fPIE" | "-fpie" => o.model = Some(Model::Pie),
            "-fno-PIC" | "-fno-pic" | "-fno-PIE" | "-fno-pie" => o.model = Some(Model::Static),
            "-shared" => o.output = Output::Shared,
            "-pie" => o.output = Output::Pie,
            "-no-pie" => o.output = Output::Executable,
            "--link-opt" | "--gc-sections" | "--icf" | "--order" | "--order-file" | "--emit-relocs" | "--explain"
            | "--workers" | "--worker-timeout" | "--key" | "--trusted-network" | "--jobs" | "--cache" | "--passes" => {
                return Err(format!(
                    "{a} is an option of RYVEX, which LLVM does not have: llvm is chosen ({origin}); without {a}, or \
                     with --compiler ryvex"
                ));
            }
            _ if a.starts_with("-m") || a.ends_with("omit-frame-pointer") => {
                return Err(format!(
                    "{a}: with llvm the functions of {file} say this themselves: give {a} to the front-end that \
                     writes them (llvm is chosen: {origin})"
                ));
            }
            _ => return Err(format!("unknown option {a} (llvm is chosen: {origin})")),
        }
    }
    if o.object && o.output != Output::Executable {
        return Err(format!("{}: --object writes an object: -fPIC makes one for it", o.output.flag()));
    }
    Ok(o)
}

/// Why LLVM does not build a file that is not LLVM IR.
pub fn not_for_llvm(file: &str) -> &'static str {
    match Path::new(file).extension().and_then(|e| e.to_str()) {
        Some("wasm") => "a WebAssembly module, which LLVM writes and does not read",
        Some("class" | "jar") => "Java bytecode, which LLVM does not read",
        _ => "a file of the IR of RYVEX, which only RYVEX reads",
    }
}

pub fn build(file: &str, args: Vec<String>, origin: Origin) -> Result<ExitCode, String> {
    let o = parse(file, args, origin)?;
    let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {file}: {e}"))?;
    let module = scan(&text);
    let named = crate::ir::default_target(file);
    let known = module.triple.as_deref().is_none_or(|t| ryvex_llvm::module_target(t).is_some());
    if let (Some(asked), Some(triple)) = (o.target, &module.triple)
        && (!known || (asked.arch, asked.os) != (named.arch, named.os))
    {
        return Err(format!(
            "{file} is for {triple}: LLVM IR is for the target its front-end wrote it for, not for {}",
            asked.name()
        ));
    }
    let target = o.target.unwrap_or(named);
    if !known && !o.object {
        let triple = module.triple.as_deref().unwrap_or_default();
        return Err(format!("{file} is for {triple}, which RYVEX does not link for: --object, then the linker for it"));
    }
    let triple = match target.os {
        // The system RYVEX links the programs of macOS for.
        Os::Macos if !o.object => Some(format!(
            "{}-apple-macosx{}",
            if target.arch == Arch::Aarch64 { "arm64" } else { "x86_64" },
            ryvex_codegen::ld64::PLATFORM_VERSION
        )),
        // RYVEX links the objects of LLVM for Windows with MinGW-w64.
        Os::Windows if module.triple.is_none() => {
            Some(driver::triple(target).replace("-pc-windows-msvc", "-w64-windows-gnu"))
        }
        _ => module.triple.clone().or(o.target.map(driver::triple)),
    };
    let stem = Path::new(file).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("out".into());
    let windows = target.os == Os::Windows;
    let ext = match (o.object, windows) {
        (false, _) if target.arch == Arch::Wasm32 => ".wasm",
        (true, true) => ".obj",
        (true, false) => ".o",
        (false, true) => ".exe",
        (false, false) => "",
    };
    let out = o.out.clone().unwrap_or_else(|| PathBuf::from(format!("{stem}{ext}")));
    if std::fs::canonicalize(&out).ok() == std::fs::canonicalize(file).ok() {
        return Err(format!("{} would overwrite the input: choose another name with -o", out.display()));
    }
    if o.debug && !module.lines {
        eprintln!("     ryvex: -g: {file} has no debug information: the front-end writes it, with -g");
    }
    // What the linker is told is what the code is made for.
    let elf = target.os.elf() && target.arch != Arch::Wasm32;
    let position = elf.then(|| match (o.model.unwrap_or(module.model), o.output) {
        (Model::Pic, _) | (_, Output::Shared) => Model::Pic,
        (Model::Pie, _) | (_, Output::Pie) => Model::Pie,
        _ if target.is_android() => Model::Pie,
        _ => Model::Static,
    });
    if !o.object {
        linkable(&module, target, &o)?;
    }
    let scratch = crate::steps::Scratch::new("llvm")?;
    let object = if o.object { out.clone() } else { scratch.file("module.o") };
    let tool = compile(file, &o, origin, triple.as_deref(), module.triple.as_deref(), position, &object)?;
    let by = format!("by LLVM: {}", tool.display());
    let target_name = if known { target.name() } else { triple.unwrap_or_default() };
    if o.object {
        eprintln!("     ryvex wrote {} ({target_name}), {by}", out.display());
        return Ok(ExitCode::SUCCESS);
    }
    let bytes = std::fs::read(&object).map_err(|e| format!("cannot read {}: {e}", object.display()))?;
    let linker = link(&module, target, &o, &stem, bytes, &out)?;
    eprintln!("     ryvex wrote {} ({target_name}, linked by {linker}), {by}", out.display());
    Ok(ExitCode::SUCCESS)
}

/// Runs clang, or llc where there is no clang; their messages are shown as
/// they are.
fn compile(
    file: &str,
    o: &Options,
    origin: Origin,
    triple: Option<&str>,
    module: Option<&str>,
    position: Option<Model>,
    object: &Path,
) -> Result<PathBuf, String> {
    let (tool, is_clang) = match Tool::Clang.find() {
        Ok(clang) => (clang, true),
        // The clang the user names is not replaced.
        Err(why) if Tool::Clang.named().is_some() => return Err(format!("llvm is chosen ({origin}), and {why}")),
        Err(why) => match Tool::Llc.find() {
            Ok(llc) => (llc, false),
            Err(_) => return Err(format!("llvm is chosen ({origin}), and {why} (llc would do too)")),
        },
    };
    let mut cmd = tools::command(&tool);
    cmd.arg(&o.level);
    if is_clang {
        cmd.args(triple.map(|t| format!("--target={t}")));
        cmd.args(position.map(|m| match m {
            Model::Pic => "-fPIC",
            Model::Pie => "-fPIE",
            Model::Static => "-fno-pic",
        }));
        cmd.args(o.debug.then_some("-g"));
        if triple != module {
            cmd.arg("-Wno-override-module");
        }
        cmd.args(["-c", "-x", "ir"]);
    } else {
        cmd.args(triple.map(|t| format!("-mtriple={t}")));
        cmd.args(position.map(|m| match m {
            Model::Static => "--relocation-model=static",
            Model::Pic | Model::Pie => "--relocation-model=pic",
        }));
        cmd.arg("-filetype=obj");
        if o.level != "-O0" {
            eprintln!("     ryvex: llc compiles the module as it is: clang, which is missing, would optimize it first");
        }
    }
    cmd.arg(file).arg("-o").arg(object).stdin(std::process::Stdio::null());
    let status = cmd.status().map_err(|e| format!("cannot run {}: {e}", tool.display()))?;
    if status.success() {
        return Ok(tool);
    }
    let version = tools::version(&tool).unwrap_or_else(|| "its version is not known".into());
    let variable = if is_clang { Tool::Clang.variable() } else { Tool::Llc.variable() };
    Err(format!(
        "{} failed on {file} ({version}): an LLVM older than the one that wrote the file may not read it ({variable} \
         names another)",
        tool.display()
    ))
}

/// Whether a triple of WebAssembly names a system (`wasm32-wasip1`), as
/// `wasm32` and `wasm32-unknown-unknown` do not.
pub fn has_system(triple: &str) -> bool {
    triple.split('-').skip(1).any(|part| !matches!(part, "unknown" | "none"))
}

/// Refuses, before the work of LLVM, the links RYVEX does not make for its
/// objects.
fn linkable(module: &Module, target: Target, o: &Options) -> Result<(), String> {
    let object = "--object, then the linker of its compiler";
    let wasm = target.arch == Arch::Wasm32;
    if o.output != Output::Executable && (wasm || !target.os.elf()) {
        return Err(format!("{}: for Linux, FreeBSD and Android, not for {}", o.output.flag(), target.name()));
    }
    if o.mingw.is_some() && target.os != Os::Windows {
        return Err(format!("--mingw is for the executables of Windows, not for {}", target.name()));
    }
    if wasm {
        // A module alone, whose host gives what it does not define; one for
        // a system is linked with the C library of that system.
        return match module.triple.as_deref() {
            Some(t) if has_system(t) => {
                Err(format!("{t}: RYVEX does not link with the C library of that system: {object}"))
            }
            _ => Ok(()),
        };
    }
    let microsoft = module.triple.as_deref().is_some_and(|t| t.contains("msvc"));
    if target.os == Os::Windows && microsoft {
        return Err(format!(
            "RYVEX links the objects of LLVM for Windows with MinGW-w64, and this module is for the libraries of \
             Microsoft: {object} (lld-link)"
        ));
    }
    if !target.os.elf() && !module.main {
        return Err("no main function".into());
    }
    if target.os == Os::Linux
        && target.arch != Arch::host().unwrap_or(Arch::X86_64)
        && !crate::crosslink::applies(target)
    {
        return Err(format!("RYVEX does not link for {}: {object}", target.name()));
    }
    Ok(())
}

/// Links the object as RYVEX links its own of the same module; says by what.
fn link(
    module: &Module,
    target: Target,
    o: &Options,
    stem: &str,
    bytes: Vec<u8>,
    out: &Path,
) -> Result<String, String> {
    match target.os {
        _ if target.arch == Arch::Wasm32 => link_wasm(&bytes, out),
        Os::Windows => {
            let request = crate::mingw::Request {
                arch: target.arch,
                root: o.mingw.as_deref(),
                cxx: module.runtime.cxx,
                out,
                verbose: false,
            };
            let pieces = vec![crate::mingw::Piece::Object { name: format!("{stem}.obj"), bytes }];
            Ok(crate::mingw::described(&crate::mingw::link(&request, pieces)?))
        }
        Os::Macos => {
            let bytes = ryvex_codegen::ld64::link_executable(target.arch, &[bytes]).map_err(|e| e.0)?;
            std::fs::write(out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o755));
            Ok("ld64.lld".into())
        }
        _ => {
            crate::ir::link_object(&module.runtime, target, o.output, out, "--object", &[], || Ok(bytes))?;
            Ok(module.runtime.linker(target).into())
        }
    }
}

/// The variable that names the linker of WebAssembly.
const WASM_LD: &str = "RYVEX_WASM_LD";

/// Links an object of WebAssembly alone into a module as the backend of
/// RYVEX writes them: its memory, `main` and the symbols that are not hidden
/// exported, what it does not define imported from `env`, a stack of 1 MiB,
/// which traps rather than write over the data where it overflows.
fn link_wasm(bytes: &[u8], out: &Path) -> Result<String, String> {
    let versions = (18..=23).rev().map(|v| format!("wasm-ld-{v}"));
    let linker = match std::env::var_os(WASM_LD).filter(|v| !v.is_empty()) {
        Some(named) => tools::find_program(&named)
            .ok_or_else(|| format!("{WASM_LD}={}: no such program", named.to_string_lossy()))?,
        None => {
            ["wasm-ld".to_string()].into_iter().chain(versions).find_map(|n| tools::find_program(n.as_ref())).ok_or(
                format!(
                    "no wasm-ld in the path, the linker of LLVM for WebAssembly ({WASM_LD} names one), or --object"
                ),
            )?
        }
    };
    let scratch = crate::steps::Scratch::new("wasm-ld")?;
    let object = scratch.file("module.o");
    std::fs::write(&object, bytes).map_err(|e| format!("cannot write {}: {e}", object.display()))?;
    let mut cmd = tools::command(&linker);
    cmd.args(["--no-entry", "--export-dynamic", "--allow-undefined", "--stack-first", "-z", "stack-size=1048576"]);
    cmd.args(["main", "__main_argc_argv"].map(|name| format!("--export-if-defined={name}")));
    cmd.arg(&object).arg("-o").arg(out).stdin(std::process::Stdio::null());
    let status = cmd.status().map_err(|e| format!("cannot run {}: {e}", linker.display()))?;
    if status.success() { Ok("wasm-ld".into()) } else { Err(format!("{} failed", linker.display())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_module_says() {
        let m = scan(
            "target triple = \"x86_64-unknown-linux-gnu\"\n@_ZSt4cout = external global i8\ndefine i32 @main() {\n  \
             call swiftcc void @f()\n}\ndeclare void @__atomic_load(i64)\ndeclare i32 @\"odd name\"()\n!0 = !{i32 8, \
             !\"PIC Level\", i32 2}\n!1 = !{i32 7, !\"PIE Level\", i32 2}\n",
        );
        assert_eq!(m.triple.as_deref(), Some("x86_64-unknown-linux-gnu"));
        assert!(m.runtime.cxx && m.runtime.swift && m.main && !m.lines);
        assert_eq!(m.runtime.atomic.as_deref(), Some("__atomic_load"));
        assert_eq!(m.model, Model::Pie);
        assert_eq!(symbol("declare i32 @\"odd name\"()"), Some("odd name"));
    }

    #[test]
    fn the_options_of_ryvex_are_refused() {
        for a in
            ["--link-opt", "--explain", "--workers", "--cache", "--passes", "--jobs", "-mavx2", "-Wl,--gc-sections"]
        {
            let why = parse("x.ll", vec![a.into(), "x".into()], Origin::Command).err().unwrap();
            assert!(why.contains(a) && why.contains("--compiler"), "{why}");
        }
    }
}
