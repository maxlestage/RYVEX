//! Source files and diagnostics: every token knows the file, the line and the
//! column it comes from, and an error shows the line of source with a caret
//! under the column.

use std::fmt;
use std::path::PathBuf;
use std::rc::Rc;

/// A place in a source file. Lines and columns count from 1; column 0 means
/// no column is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Loc {
    pub file: u32,
    pub line: u32,
    pub col: u32,
}

/// A file read by the preprocessor.
#[derive(Debug)]
pub struct SourceFile {
    /// The name shown in diagnostics.
    pub name: String,
    /// Where it was read from, if it is on disk.
    pub path: Option<PathBuf>,
    pub text: Rc<str>,
    /// A header of the system or of RYVEX, whose conversions nothing is said
    /// of ([`crate::conversions`]).
    pub system: bool,
}

/// The files of one compilation, by index.
#[derive(Debug, Default)]
pub struct SourceMap {
    pub files: Vec<SourceFile>,
}

impl SourceMap {
    pub fn add(&mut self, name: String, path: Option<PathBuf>, text: Rc<str>) -> u32 {
        self.files.push(SourceFile { name, path, text, system: false });
        self.files.len() as u32 - 1
    }

    /// The text of a line, without its end.
    pub fn line(&self, loc: Loc) -> Option<&str> {
        let f = self.files.get(loc.file as usize)?;
        f.text.lines().nth(loc.line.checked_sub(1)? as usize)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Note,
}

/// One message, already placed: the file name, the line and its text are
/// copied so that diagnostics outlive the source map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    /// The file name, or empty when the message is about no place.
    pub file: String,
    pub line: u32,
    pub col: u32,
    /// The line of source, if known.
    pub source: Option<String>,
}

impl Diagnostic {
    pub fn new(severity: Severity, message: impl Into<String>) -> Diagnostic {
        Diagnostic { severity, message: message.into(), file: String::new(), line: 0, col: 0, source: None }
    }

    pub fn at(severity: Severity, message: impl Into<String>, loc: Loc, map: &SourceMap) -> Diagnostic {
        let file = map.files.get(loc.file as usize).map_or_else(String::new, |f| f.name.clone());
        let source = map.line(loc).map(|s| s.to_string());
        Diagnostic { severity, message: message.into(), file, line: loc.line, col: loc.col, source }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let what = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        if self.file.is_empty() {
            return write!(f, "{what}: {}", self.message);
        }
        if self.col > 0 {
            write!(f, "{}:{}:{}: {what}: {}", self.file, self.line, self.col, self.message)?;
        } else {
            write!(f, "{}:{}: {what}: {}", self.file, self.line, self.message)?;
        }
        if let Some(src) = &self.source {
            let num = self.line.to_string();
            write!(f, "\n {num} | {src}")?;
            if self.col > 0 {
                // The caret under the column; tabs stay tabs so that it lines up.
                let pad: String =
                    src.chars().take(self.col as usize - 1).map(|c| if c == '\t' { '\t' } else { ' ' }).collect();
                write!(f, "\n {} | {pad}^", " ".repeat(num.len()))?;
            }
        }
        Ok(())
    }
}

/// The messages of a compilation; a failed compilation has at least one
/// error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics(pub Vec<Diagnostic>);

impl Diagnostics {
    pub fn has_errors(&self) -> bool {
        self.0.iter().any(|d| d.severity == Severity::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.0.iter().filter(|d| d.severity == Severity::Error)
    }

    pub fn single(d: Diagnostic) -> Diagnostics {
        Diagnostics(vec![d])
    }
}

impl fmt::Display for Diagnostics {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (i, d) in self.0.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{d}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Diagnostics {}

/// An error at a place, before it is rendered with the source map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub loc: Loc,
    pub message: String,
}

impl Error {
    pub fn new(loc: Loc, message: impl Into<String>) -> Error {
        Error { loc, message: message.into() }
    }

    pub fn render(&self, map: &SourceMap) -> Diagnostic {
        Diagnostic::at(Severity::Error, self.message.clone(), self.loc, map)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caret_under_the_column() {
        let mut map = SourceMap::default();
        map.add("a.c".into(), None, "int x;\nint y = ;\n".into());
        let d = Error::new(Loc { file: 0, line: 2, col: 9 }, "expected an expression").render(&map);
        assert_eq!(d.to_string(), "a.c:2:9: error: expected an expression\n 2 | int y = ;\n   |         ^");
    }
}
