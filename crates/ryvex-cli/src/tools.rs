//! The tools of LLVM on this machine: clang, clang++, swiftc and llc. They
//! are looked for by their names in the path, `ryvex` itself passed over (a
//! link named `clang++` to it), or where a variable says.

use crate::driver::LINKING;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Clang,
    ClangXx,
    Swiftc,
    Llc,
}

/// The versions of LLVM a distribution installs under names of their own
/// (`clang++-21`): those whose IR RYVEX reads, the newest first.
const VERSIONS: std::ops::RangeInclusive<u32> = 18..=23;

impl Tool {
    pub const ALL: [Tool; 4] = [Tool::Clang, Tool::ClangXx, Tool::Swiftc, Tool::Llc];

    pub fn name(self) -> &'static str {
        match self {
            Tool::Clang => "clang",
            Tool::ClangXx => "clang++",
            Tool::Swiftc => "swiftc",
            Tool::Llc => "llc",
        }
    }

    /// The variable that names the program, instead of the path.
    pub fn variable(self) -> &'static str {
        match self {
            Tool::Clang => "RYVEX_CLANG",
            Tool::ClangXx => "RYVEX_CLANGXX",
            Tool::Swiftc => "RYVEX_SWIFTC",
            Tool::Llc => "RYVEX_LLC",
        }
    }

    /// How it is installed.
    pub fn install(self) -> &'static str {
        match self {
            Tool::Clang | Tool::ClangXx => {
                "install clang (the package clang of Debian, Ubuntu, Fedora and Arch, the command line tools of Xcode)"
            }
            Tool::Swiftc => "install the Swift toolchain (https://www.swift.org/install)",
            Tool::Llc => "install the tools of LLVM (the package llvm of Debian, Ubuntu, Fedora and Arch)",
        }
    }

    /// The program the user names for it.
    pub fn named(self) -> Option<std::ffi::OsString> {
        std::env::var_os(self.variable()).filter(|v| !v.is_empty())
    }

    /// Where the tool is; the error says what to install.
    pub fn find(self) -> Result<PathBuf, String> {
        if let Some(named) = self.named() {
            return find_program(&named).ok_or_else(|| {
                format!("{}={}: no such program, or RYVEX itself", self.variable(), named.to_string_lossy())
            });
        }
        let versioned = VERSIONS.rev().filter(|_| self != Tool::Swiftc).map(|v| format!("{}-{v}", self.name()));
        std::iter::once(self.name().to_string())
            .chain(versioned)
            .find_map(|name| find_program(name.as_ref()))
            .ok_or_else(|| {
                format!("{} is not in the path: {}, or name it in {}", self.name(), self.install(), self.variable())
            })
    }
}

/// Whether a program is this very `ryvex` (a link to it, of either kind).
pub fn is_ryvex(program: &Path) -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(program), std::fs::canonicalize(&me))
        && a == b
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (std::fs::metadata(program), std::fs::metadata(&me)) {
            return (a.dev(), a.ino()) == (b.dev(), b.ino());
        }
    }
    false
}

fn executable(program: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(program) else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

/// The first program with this name that is `wanted`: the one of its path,
/// or those of the path of the system.
fn locate(name: &OsStr, wanted: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let is = |p: &PathBuf| executable(p) && wanted(p);
    if Path::new(name).components().count() > 1 {
        return Some(PathBuf::from(name)).filter(is);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).filter(|d| !d.as_os_str().is_empty()).map(|d| d.join(name)).find(is)
}

/// A program named by its path or to be found in the path; never RYVEX.
pub fn find_program(name: &OsStr) -> Option<PathBuf> {
    locate(name, |p| !is_ryvex(p))
}

/// The compiler of this system that a variable of make (`CXX`, `SWIFTC`)
/// names, unless it is RYVEX (`make CXX="ryvex c++"` has it in the
/// environment of its commands), else the first of `names` in the path.
pub fn system(variable: &str, names: &[&str]) -> String {
    let text = |p: PathBuf| p.to_string_lossy().into_owned();
    let named = std::env::var(variable).ok().filter(|v| {
        let ryvex = Path::new(v).file_name().is_some_and(|n| n.to_string_lossy().contains("ryvex"));
        !v.is_empty() && !v.contains(char::is_whitespace) && !ryvex
    });
    if let Some(named) = named {
        match locate(named.as_ref(), |_| true) {
            // Only RYVEX has that name.
            Some(p) if is_ryvex(&p) && find_program(named.as_ref()).is_none() => {}
            // One that is missing is named by the error of its run.
            _ => return find_program(named.as_ref()).map_or(named, text),
        }
    }
    names.iter().find_map(|n| find_program(n.as_ref())).map_or(names[0].to_string(), text)
}

/// A command of a tool: a `ryvex` it would start in its turn, by a name of
/// the path, stops rather than going around ([`refuse_loop`]).
pub fn command(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env(LINKING, "1");
    cmd
}

/// Refuses to run as a driver under a tool that RYVEX itself started.
pub fn refuse_loop(tool: Tool) -> Result<(), String> {
    if std::env::var_os(LINKING).is_none() {
        return Ok(());
    }
    Err(format!(
        "the {} RYVEX runs has started RYVEX again (a script of that name, or a program that takes it from the \
         path): name the real one in {}",
        tool.name(),
        tool.variable()
    ))
}

/// The first line of `--version` of a tool.
pub fn version(program: &Path) -> Option<String> {
    let out = command(program).arg("--version").output().ok().filter(|o| o.status.success())?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // llc names LLVM's site first.
    let line = text.lines().map(str::trim).find(|l| l.contains("version")).or(text.lines().next())?;
    Some(line.to_string())
}

/// Becomes the real tool, with this command line: its output, its exit
/// status and the signals are its own.
pub fn become_tool(program: &Path, args: &[String]) -> Result<std::process::ExitCode, String> {
    let mut cmd = command(program);
    cmd.args(args);
    let failed = |e: std::io::Error| format!("cannot run {}: {e}", program.display());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(failed(cmd.exec()))
    }
    #[cfg(not(unix))]
    cmd.status().map(crate::exit_code).map_err(failed)
}
