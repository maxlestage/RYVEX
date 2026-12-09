//! Which compiler builds the code: RYVEX's own backend, plugged into rustc in
//! place of LLVM, or rustc's default LLVM backend.
//!
//! The choice is `ryvex compiler use <name>` (kept in `RYVEX_HOME/config`), or
//! `RYVEX_COMPILER` for one command. RYVEX's backend is a library rustc loads
//! with `-Zcodegen-backend`; it is found in `RYVEX_BACKEND`, in
//! `RYVEX_HOME/backend/`, or next to the `ryvex` program.

use ryvex_cache::Home;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// The nightly of rustc the backend is built for: rustc's internal interfaces
/// change from one nightly to the next.
pub const BACKEND_TOOLCHAIN: &str = "nightly-2026-12-08";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compiler {
    Ryvex { backend: PathBuf },
    Llvm,
}

pub const NAMES: [&str; 2] = ["ryvex", "llvm"];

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

fn config_file(home: &Home) -> PathBuf {
    home.root.join("config")
}

/// The compiler chosen, by `RYVEX_COMPILER` or the configuration; RYVEX's own
/// when its backend is installed, LLVM otherwise.
pub fn select(home: &Home) -> Result<Compiler, String> {
    let chosen = std::env::var("RYVEX_COMPILER").ok().or_else(|| {
        fs::read_to_string(config_file(home))
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("compiler=").map(|s| s.trim().to_string()))
    });
    match chosen.as_deref() {
        Some("llvm") => Ok(Compiler::Llvm),
        Some("ryvex") => find_backend(home).map(|backend| Compiler::Ryvex { backend }).ok_or_else(|| {
            "the RYVEX backend is not installed (ryvex doctor says where it is looked for); \
             `ryvex compiler use llvm` builds with rustc's LLVM meanwhile"
                .to_string()
        }),
        Some(other) => Err(format!("unknown compiler \"{other}\": choose ryvex or llvm")),
        None => Ok(find_backend(home).map(|backend| Compiler::Ryvex { backend }).unwrap_or(Compiler::Llvm)),
    }
}

/// Keeps the choice for the next commands.
pub fn set(home: &Home, name: &str) -> Result<(), String> {
    if !NAMES.contains(&name) {
        return Err(format!("unknown compiler \"{name}\": choose ryvex or llvm"));
    }
    fs::create_dir_all(&home.root).map_err(|e| e.to_string())?;
    let file = config_file(home);
    let mut lines: Vec<String> = fs::read_to_string(&file)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with("compiler="))
        .map(str::to_string)
        .collect();
    lines.push(format!("compiler={name}"));
    fs::write(&file, lines.join("\n") + "\n").map_err(|e| e.to_string())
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
            // A panic stops the program: the backend unwinds on x86-64,
            // AArch64 and RISC-V only, and abort is right on every target.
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
                None => "RYVEX's native Rust backend (not installed)".into(),
            },
        ),
        ("llvm", rustc_found(), "rustc's default backend".into()),
    ]
}

fn rustc_found() -> bool {
    Command::new("rustc").arg("--version").output().is_ok_and(|o| o.status.success())
}
