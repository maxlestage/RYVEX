//! Which compiler builds the code: RYVEX, or LLVM (rustc's own backend,
//! clang, clang++, swiftc). It is the choice of the user, the same for every
//! language, and it is never replaced in silence: where the compiler chosen
//! refuses a program or is not installed, the build fails and says so.
//!
//! From the strongest: `--compiler ryvex|llvm` on the command, `RYVEX_COMPILER`,
//! the choice kept for the language (`ryvex compiler use llvm --for swift`),
//! the choice kept for all (`ryvex compiler use llvm`), both in
//! `RYVEX_HOME/config` (`compiler.swift=llvm`, `compiler=llvm`). Where nobody
//! chose, RYVEX builds; Rust alone falls back to LLVM, and says it, where the
//! backend of RYVEX for rustc is not installed.
//!
//! That backend is a library rustc loads with `-Zcodegen-backend`; it is found
//! in `RYVEX_BACKEND`, in `RYVEX_HOME/backend/`, or next to the `ryvex`
//! program.

use ryvex_cache::Home;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The nightly of rustc the backend is built for: rustc's internal interfaces
/// change from one nightly to the next.
pub const BACKEND_TOOLCHAIN: &str = "nightly-2026-12-08";

/// The compilers one chooses between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Ryvex,
    Llvm,
}

impl Choice {
    pub fn name(self) -> &'static str {
        match self {
            Choice::Ryvex => "ryvex",
            Choice::Llvm => "llvm",
        }
    }

    pub fn parse(name: &str) -> Result<Choice, String> {
        match name.trim() {
            "ryvex" => Ok(Choice::Ryvex),
            "llvm" => Ok(Choice::Llvm),
            _ => Err(format!("unknown compiler \"{name}\": choose ryvex or llvm")),
        }
    }
}

/// The languages whose programs RYVEX and LLVM both build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Rust,
    Cxx,
    Swift,
    LlvmIr,
    C,
}

impl Language {
    pub const ALL: [Language; 5] = [Language::Rust, Language::Cxx, Language::Swift, Language::LlvmIr, Language::C];

    pub fn name(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::Cxx => "c++",
            Language::Swift => "swift",
            Language::LlvmIr => "llvm-ir",
            Language::C => "c",
        }
    }

    pub fn parse(name: &str) -> Result<Language, String> {
        let known = match name.trim() {
            "cpp" | "cxx" => Some(Language::Cxx),
            name => Language::ALL.into_iter().find(|l| l.name() == name),
        };
        known.ok_or_else(|| {
            let names: Vec<&str> = Language::ALL.iter().map(|l| l.name()).collect();
            format!(
                "unknown language \"{name}\": choose one of {} (any other reaches RYVEX and LLVM as LLVM IR: llvm-ir)",
                names.join(", ")
            )
        })
    }

    /// The commands of RYVEX that build it.
    pub fn commands(self) -> &'static str {
        match self {
            Language::Rust => "ryvex build, run, test...",
            Language::Cxx => "ryvex c++",
            Language::Swift => "ryvex swiftc",
            Language::LlvmIr => "ryvex ir build FILE.ll",
            Language::C => "ryvex cc",
        }
    }
}

/// Where a choice comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// `--compiler`.
    Command,
    /// `RYVEX_COMPILER`.
    Environment,
    /// `ryvex compiler use NAME --for LANGUAGE`.
    KeptForLanguage(Language),
    /// `ryvex compiler use NAME`.
    KeptForAll,
    /// Nobody chose.
    Default,
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Origin::Command => write!(f, "--compiler"),
            Origin::Environment => write!(f, "RYVEX_COMPILER"),
            Origin::KeptForLanguage(l) => write!(f, "kept for {} (ryvex compiler use)", l.name()),
            Origin::KeptForAll => write!(f, "kept for all (ryvex compiler use)"),
            Origin::Default => write!(f, "the default"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selected {
    pub choice: Choice,
    pub origin: Origin,
}

/// Takes `--compiler NAME` and `--compiler=NAME` out of the arguments; the
/// last one wins. What comes after `--` belongs to the program.
pub fn take_option(args: &mut Vec<String>) -> Result<Option<Choice>, String> {
    let mut chosen = None;
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        if args[i] == "--compiler" {
            args.remove(i);
            if i >= args.len() {
                return Err("--compiler needs a name: ryvex or llvm".into());
            }
            chosen = Some(Choice::parse(&args.remove(i))?);
        } else if let Some(name) = args[i].strip_prefix("--compiler=") {
            chosen = Some(Choice::parse(name)?);
            args.remove(i);
        } else {
            i += 1;
        }
    }
    Ok(chosen)
}

fn config_file(home: &Home) -> PathBuf {
    home.root.join("config")
}

/// The choice a line of the configuration keeps: `compiler=NAME` for all,
/// `compiler.LANGUAGE=NAME` for one language; `None` for the other lines.
fn kept_line(line: &str) -> Option<(Option<&str>, &str)> {
    let (key, value) = line.split_once('=')?;
    match key.trim() {
        "compiler" => Some((None, value)),
        key => Some((Some(key.strip_prefix("compiler.")?), value)),
    }
}

/// The choices the configuration keeps, in its order.
fn kept(home: &Home) -> Result<Vec<(Option<Language>, Choice)>, String> {
    let file = config_file(home);
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("cannot read {}, which keeps the choice of the compiler: {e}", file.display())),
    };
    text.lines()
        .filter_map(kept_line)
        .map(|(language, name)| {
            let language = language.map(Language::parse).transpose();
            language.and_then(|l| Ok((l, Choice::parse(name)?))).map_err(|e| format!("{}: {e}", file.display()))
        })
        .collect()
}

/// The compiler of a language: `given` is what `--compiler` says on the
/// command. For Rust the default is that of [`select_rust`].
pub fn choose(home: &Home, language: Language, given: Option<Choice>) -> Result<Selected, String> {
    if let Some(choice) = given {
        return Ok(Selected { choice, origin: Origin::Command });
    }
    if let Some(name) = std::env::var_os("RYVEX_COMPILER").filter(|v| !v.is_empty()) {
        let choice = Choice::parse(&name.to_string_lossy()).map_err(|e| format!("RYVEX_COMPILER: {e}"))?;
        return Ok(Selected { choice, origin: Origin::Environment });
    }
    let kept = kept(home)?;
    let of = |wanted: Option<Language>| kept.iter().find(|(l, _)| *l == wanted).map(|(_, choice)| *choice);
    if let Some(choice) = of(Some(language)) {
        return Ok(Selected { choice, origin: Origin::KeptForLanguage(language) });
    }
    if let Some(choice) = of(None) {
        return Ok(Selected { choice, origin: Origin::KeptForAll });
    }
    let installed = language != Language::Rust || find_backend(home).is_some();
    Ok(Selected { choice: if installed { Choice::Ryvex } else { Choice::Llvm }, origin: Origin::Default })
}

/// Rewrites the lines of the configuration that keep the choices `gone`
/// names, with `added` at the end; every other line stays.
fn rewrite(home: &Home, gone: impl Fn(Option<&str>) -> bool, added: Option<String>) -> Result<bool, String> {
    let file = config_file(home);
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read {}: {e}", file.display())),
    };
    let before = text.lines().count();
    let mut lines: Vec<String> = text
        .lines()
        .filter(|l| !kept_line(l).is_some_and(|(language, _)| gone(language)))
        .map(str::to_string)
        .collect();
    let removed = lines.len() < before;
    if !removed && added.is_none() {
        return Ok(false);
    }
    lines.extend(added);
    fs::create_dir_all(&home.root).map_err(|e| format!("cannot create {}: {e}", home.root.display()))?;
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    fs::write(&file, text).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    Ok(removed)
}

fn is_of(name: Option<&str>, language: Option<Language>) -> bool {
    match (name, language) {
        (None, None) => true,
        (Some(name), Some(language)) => Language::parse(name) == Ok(language),
        _ => false,
    }
}

/// Keeps a choice for the next commands, for one language or for all.
pub fn keep(home: &Home, choice: Choice, language: Option<Language>) -> Result<(), String> {
    let line = match language {
        Some(l) => format!("compiler.{}={}", l.name(), choice.name()),
        None => format!("compiler={}", choice.name()),
    };
    rewrite(home, |name| is_of(name, language), Some(line)).map(|_| ())
}

/// Forgets the choice kept for one language, or the one kept for all; says
/// whether there was one.
pub fn forget(home: &Home, language: Option<Language>) -> Result<bool, String> {
    rewrite(home, |name| is_of(name, language), None)
}

/// Forgets every choice kept.
pub fn forget_everything(home: &Home) -> Result<bool, String> {
    rewrite(home, |_| true, None)
}

/// The line that says, after a refusal of RYVEX, how LLVM builds the same
/// thing, which RYVEX never does by itself: `command` is the command of it.
pub fn with_llvm(command: &str, language: Language) -> String {
    format!(
        "     to build this with LLVM: {command} (or RYVEX_COMPILER=llvm; from now on: ryvex compiler use llvm --for {})",
        language.name()
    )
}

/// The compiler of the Cargo commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compiler {
    Ryvex { backend: PathBuf },
    Llvm,
}

fn backend_file_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "librustc_codegen_ryvex.dylib"
    } else if cfg!(windows) {
        "rustc_codegen_ryvex.dll"
    } else {
        "librustc_codegen_ryvex.so"
    }
}

/// Where RYVEX's backend is, if it is installed.
pub fn find_backend(home: &Home) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RYVEX_BACKEND").map(PathBuf::from) {
        return p.exists().then_some(p);
    }
    let mut candidates = vec![home.root.join("backend").join(backend_file_name())];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(backend_file_name()));
        candidates.push(dir.join("../lib").join(backend_file_name()));
    }
    candidates.into_iter().find(|p| p.exists())
}

/// Where the backend was looked for.
fn not_found(home: &Home) -> String {
    match std::env::var_os("RYVEX_BACKEND") {
        Some(p) => format!("RYVEX_BACKEND names {}, which does not exist", Path::new(&p).display()),
        None => {
            let kept = home.root.join("backend").join(backend_file_name());
            format!("neither {} nor {} next to ryvex", kept.display(), backend_file_name())
        }
    }
}

/// The compiler of a Cargo command, and where the choice comes from: RYVEX's
/// own backend where nobody chose and it is installed, LLVM where it is not.
/// The compiler chosen and not installed is an error.
pub fn select_rust(home: &Home, given: Option<Choice>) -> Result<(Compiler, Origin), String> {
    let selected = choose(home, Language::Rust, given)?;
    let compiler = match selected.choice {
        Choice::Ryvex => {
            let backend = find_backend(home).ok_or_else(|| {
                format!(
                    "ryvex is chosen for Rust ({}), and its backend of rustc is not installed (ryvex doctor says where \
                     it is looked for)\n{}",
                    selected.origin,
                    with_llvm("ryvex build --compiler llvm", Language::Rust)
                )
            })?;
            Compiler::Ryvex { backend }
        }
        Choice::Llvm => {
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            if crate::tools::find_program(&cargo).is_none() {
                return Err(format!(
                    "llvm builds Rust ({}) by cargo, which is not installed: {RUSTUP}",
                    selected.origin
                ));
            }
            Compiler::Llvm
        }
    };
    Ok((compiler, selected.origin))
}

impl Compiler {
    pub fn name(&self) -> &'static str {
        match self {
            Compiler::Ryvex { .. } => "ryvex",
            Compiler::Llvm => "llvm",
        }
    }

    /// Makes Cargo use this compiler.
    pub fn configure(&self, cmd: &mut Command) {
        if let Compiler::Ryvex { backend } = self {
            cmd.env("RUSTUP_TOOLCHAIN", BACKEND_TOOLCHAIN);
            let mut flags: Vec<String> = match std::env::var("CARGO_ENCODED_RUSTFLAGS") {
                Ok(f) if !f.is_empty() => f.split('\u{1f}').map(str::to_string).collect(),
                _ => std::env::var("RUSTFLAGS").unwrap_or_default().split_whitespace().map(str::to_string).collect(),
            };
            flags.push(format!("-Zcodegen-backend={}", backend.display()));
            // A panic stops the program: abort is right on every target,
            // and its code is smaller, without landing blocks or tables.
            flags.push("-Cpanic=abort".into());
            cmd.env_remove("RUSTFLAGS");
            cmd.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"));
        }
    }
}

/// The compilers, whether each one can be used, and what it is.
pub fn list(home: &Home) -> Vec<(&'static str, bool, String)> {
    let backend = find_backend(home);
    vec![
        (
            "ryvex",
            backend.is_some(),
            match &backend {
                Some(p) => format!("RYVEX's native Rust backend ({})", p.display()),
                None => format!("RYVEX's native Rust backend (not installed: {})", not_found(home)),
            },
        ),
        ("llvm", rustc_found(), "rustc's default backend".into()),
    ]
}

/// How rustc and its LLVM are installed.
pub const RUSTUP: &str = "rustup (https://rustup.rs) installs rustc, its LLVM and cargo";

pub fn rustc_found() -> bool {
    Command::new("rustc").arg("--version").output().is_ok_and(|o| o.status.success())
}

const USAGE: &str = "\
ryvex compiler list                       which compiler builds each language, and why
ryvex compiler use ryvex|llvm             the compiler of every language from now on
ryvex compiler use ryvex|llvm --for LANG  that of one language: rust, c++, swift, llvm-ir, c
ryvex compiler forget [--for LANG|--all]  forget the choice kept for all, for one language, or every one
";

/// `ryvex compiler`.
pub fn command(home: &Home, mut args: Vec<String>) -> Result<(), String> {
    let sub = if args.is_empty() { "list".to_string() } else { args.remove(0) };
    let mut language = None;
    let mut everything = false;
    let mut names = vec![];
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--for" {
            let name = it.next().ok_or("--for needs a language: rust, c++, swift, llvm-ir or c")?;
            language = Some(Language::parse(&name)?);
        } else if let Some(name) = a.strip_prefix("--for=") {
            language = Some(Language::parse(name)?);
        } else if a == "--all" && sub == "forget" {
            everything = true;
        } else {
            names.push(a);
        }
    }
    let of = |l: Option<Language>| l.map(|l| format!(" {}", l.name())).unwrap_or_default();
    match sub.as_str() {
        "list" if names.is_empty() && language.is_none() => print_list(home),
        "use" => {
            let [name] = names.as_slice() else { return Err(format!("which compiler?\n{USAGE}")) };
            let choice = Choice::parse(name)?;
            keep(home, choice, language)?;
            println!("ryvex builds{} with {} from now on", of(language), choice.name());
            remind(home, choice, language)
        }
        "forget" if names.is_empty() && !(everything && language.is_some()) => {
            let found = if everything { forget_everything(home)? } else { forget(home, language)? };
            let what = match language {
                _ if everything => "any language".to_string(),
                Some(l) => l.name().to_string(),
                None => "all".to_string(),
            };
            println!(
                "ryvex: {} for {what}",
                if found { "forgotten, the compiler that was kept" } else { "no compiler was kept" }
            );
            print_list(home)
        }
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            Ok(())
        }
        "list" | "forget" => Err(format!("ryvex compiler {sub}: unknown argument\n{USAGE}")),
        _ => Err(format!("ryvex compiler {sub}: use list, use or forget\n{USAGE}")),
    }
}

/// After a choice is kept, what is still stronger than it, or not installed.
fn remind(home: &Home, choice: Choice, language: Option<Language>) -> Result<(), String> {
    for l in Language::ALL.into_iter().filter(|l| language.is_none_or(|wanted| wanted == *l)) {
        let selected = choose(home, l, None)?;
        if selected.origin == Origin::Environment && selected.choice != choice {
            eprintln!("     ryvex: RYVEX_COMPILER={} is set here, and is stronger", selected.choice.name());
            break;
        }
        if selected.choice != choice {
            eprintln!(
                "     ryvex: {} keeps its own choice, {} (ryvex compiler forget --for {})",
                l.name(),
                selected.choice.name(),
                l.name()
            );
        } else if l == Language::Rust && choice == Choice::Ryvex && find_backend(home).is_none() {
            eprintln!("     ryvex: its backend of rustc is not installed: the builds of Rust fail until it is");
        }
    }
    Ok(())
}

fn print_list(home: &Home) -> Result<(), String> {
    let current = choose(home, Language::Rust, None)?.choice.name();
    for (name, available, what) in list(home) {
        let mark = if current == name { "*" } else { " " };
        let state = if available { "available" } else { "missing" };
        println!("{mark} {name:<6} {state:<10} {what}");
    }
    println!();
    println!("  {:<9} {:<9} {:<41} built by", "language", "compiler", "chosen by");
    for language in Language::ALL {
        let Selected { choice, origin } = choose(home, language, None)?;
        let mut why = origin.to_string();
        if origin == Origin::Default && choice == Choice::Llvm {
            why = "the default: no RYVEX backend of rustc".into();
        }
        println!("  {:<9} {:<9} {why:<41} {}", language.name(), choice.name(), language.commands());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn the_option_is_taken_out_before_the_program() {
        let mut args = words("--release --compiler llvm x --compiler=ryvex -- --compiler llvm");
        assert_eq!(take_option(&mut args), Ok(Some(Choice::Ryvex)));
        assert_eq!(args, words("--release x -- --compiler llvm"));
        assert!(take_option(&mut words("--compiler gcc")).unwrap_err().contains("ryvex or llvm"));
        assert!(take_option(&mut words("--compiler")).is_err());
    }

    #[test]
    fn the_lines_of_the_configuration() {
        assert_eq!(kept_line("compiler=llvm"), Some((None, "llvm")));
        assert_eq!(kept_line("compiler.swift=ryvex"), Some((Some("swift"), "ryvex")));
        assert_eq!(kept_line("compilers=llvm"), None);
        assert_eq!(kept_line("# a note"), None);
        assert!(Language::parse("zig").unwrap_err().contains("rust, c++, swift, llvm-ir, c"));
    }
}
