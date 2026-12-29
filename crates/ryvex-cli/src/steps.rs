//! The steps of the drivers of the other compilers (`ryvex c++`,
//! `ryvex swiftc`): the front-end that writes LLVM IR, RYVEX, the link. Each
//! is shown with `-v`, and only shown with `-###`.

use crate::compiler::{self, Language};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Why a driver stops before its end.
#[derive(Debug)]
pub enum Stop {
    /// A tool failed, and said why: its exit status is that of the command.
    Status(ExitCode),
    /// An error of RYVEX.
    Message(String),
}

impl From<String> for Stop {
    fn from(message: String) -> Stop {
        Stop::Message(message)
    }
}

/// How the command is written in the messages: `ryvex c++`.
pub struct Driver {
    pub name: &'static str,
    pub language: Language,
}

impl Driver {
    /// What RYVEX refuses, with the way to build it with LLVM.
    pub fn refused(&self, why: &str) -> Stop {
        let hint = compiler::with_llvm(&format!("{} --compiler llvm ...", self.name), self.language);
        Stop::Message(format!("{}: {why}\n{hint}", self.name))
    }

    /// An option RYVEX does not honour, by its name.
    pub fn option(&self, option: &str, why: &str) -> Stop {
        self.refused(&format!("{option}: {why}"))
    }
}

pub struct Steps {
    pub shown: bool,
    pub dry: bool,
    /// The workers that make the objects of the LLVM IR.
    pub workers: Option<crate::unit::Workers>,
}

/// A word of a command line, quoted where a shell needs it.
fn quoted(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_=+./,:@%^".contains(c);
    if !word.is_empty() && word.chars().all(plain) { word.into() } else { format!("'{}'", word.replace('\'', "'\\''")) }
}

impl Steps {
    fn show(&self, program: &str, args: &[String]) {
        if self.shown || self.dry {
            let words: Vec<String> = args.iter().map(|a| quoted(a)).collect();
            eprintln!(" {} {}", quoted(program), words.join(" "));
        }
    }

    /// Runs a tool, whose messages go where those of the command go.
    pub fn run(&self, program: &Path, args: &[String]) -> Result<(), Stop> {
        self.show(&program.to_string_lossy(), args);
        if self.dry {
            return Ok(());
        }
        let status = crate::tools::command(program).args(args).status();
        let status = status.map_err(|e| format!("cannot run {}: {e}", program.display()))?;
        if status.success() && !ryvex_cache::interrupt::interrupted() {
            return Ok(());
        }
        Err(Stop::Status(crate::exit_code(status)))
    }

    /// A command with nothing for RYVEX to compile: the tool does it.
    pub fn given(program: &Path, args: Vec<String>) -> Result<(), Stop> {
        crate::tools::become_tool(program, &args).map_or_else(|e| Err(e.into()), |code| Err(Stop::Status(code)))
    }

    /// The object of a file of LLVM IR, by RYVEX: `name` is the source it
    /// comes from, `options` those of `ryvex ir build` (the level, `-g`, the
    /// cache).
    pub fn ryvex(&self, driver: &Driver, ll: &Path, name: &str, options: &[String], out: &Path) -> Result<(), Stop> {
        let ll = ll.to_string_lossy().into_owned();
        let mut args = vec!["ir".to_string(), "build".into(), ll.clone(), "--object".into()];
        args.extend(options.iter().cloned());
        args.extend(["-o".to_string(), out.to_string_lossy().into_owned()]);
        self.show("ryvex", &args);
        if self.dry {
            return Ok(());
        }
        if let Some(workers) = &self.workers {
            let level = options.iter().find_map(|o| Some(o.strip_prefix("-O")?.parse().unwrap_or(2)));
            let text = std::fs::read_to_string(&ll).map_err(|e| format!("cannot read {ll}: {e}"))?;
            let debug = options.iter().any(|o| o == "-g");
            if let Some(object) = crate::unit::make_ir(workers, text, level.unwrap_or(2), debug, name) {
                return std::fs::write(out, object)
                    .map_err(|e| Stop::Message(format!("{}: cannot write {}: {e}", driver.name, out.display())));
            }
        }
        crate::ir::object_of(&ll, name, args.split_off(3)).map_err(|e| {
            // The file of LLVM IR is gone when the message is read.
            let why = e.replace(&ll, name);
            if why.starts_with("cannot write") {
                return Stop::Message(format!("{}: {why}", driver.name));
            }
            driver.refused(&why)
        })
    }
}

/// A directory of the files between the steps, destroyed at the end.
pub struct Scratch(PathBuf, #[allow(dead_code)] ryvex_cache::interrupt::Careful);

impl Scratch {
    pub fn new(driver: &str) -> Result<Scratch, String> {
        let base = std::env::temp_dir();
        for i in 0..1000 {
            let dir = base.join(format!("ryvex-{driver}-{}-{i}", std::process::id()));
            match private_dir(&dir) {
                Ok(()) => return Ok(Scratch(dir, ryvex_cache::interrupt::Careful::new())),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
            }
        }
        Err(format!("cannot create a directory under {}", base.display()))
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A new directory only its owner can read, where that can be said.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// The name of a source without its directory and its extension.
pub fn stem(source: &str) -> String {
    let path = Path::new(source);
    path.file_stem().map_or_else(|| source.to_string(), |s| s.to_string_lossy().into_owned())
}

/// Says in one line what the command asks that RYVEX does not do, and that
/// does not change what the program does.
pub fn say_without_effect(driver: &Driver, options: &[String]) {
    if !options.is_empty() {
        eprintln!(
            "     {}: without effect with the compiler ryvex, which has no such thing: {}",
            driver.name,
            options.join(" ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_quoted_for_a_shell() {
        assert_eq!(quoted("-DA=1"), "-DA=1");
        assert_eq!(quoted("-DS=\"a b\""), "'-DS=\"a b\"'");
        assert_eq!(quoted("it's"), "'it'\\''s'");
        assert_eq!(quoted(""), "''");
        assert_eq!(stem("dir/a.b.cpp"), "a.b");
    }
}
