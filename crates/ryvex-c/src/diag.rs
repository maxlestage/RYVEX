//! Source files and diagnostics: every token knows the file, the line and the
//! column it comes from, and an error shows the line of source with a caret
//! under the column.

use std::collections::HashMap;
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
    /// Not a file that was read: a name that `#line` gives.
    pub said: bool,
}

/// What `#line` and the line markers of a preprocessor say of the lines
/// that follow them, in the files that have some.
#[derive(Clone, Debug, Default)]
pub struct Lines(HashMap<u32, Vec<Said>>);

/// From a line of a file on, the file and the line it is said to be.
#[derive(Clone, Copy, Debug)]
struct Said {
    from: u32,
    file: u32,
    line: u32,
}

impl Lines {
    /// Says that the line `from.line` of `from.file` is the line `line` of
    /// `file`, and what follows the next ones.
    pub fn say(&mut self, from: Loc, file: u32, line: u32) {
        let of_file = self.0.entry(from.file).or_default();
        let said = Said { from: from.line, file, line };
        match of_file.binary_search_by_key(&from.line, |s| s.from) {
            Ok(i) => of_file[i] = said,
            Err(i) => of_file.insert(i, said),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// All that is said, in the order of the files and of their lines: from
    /// where on, and the file and the line said.
    pub fn all(&self) -> Vec<(Loc, u32, u32)> {
        let mut files: Vec<_> = self.0.iter().collect();
        files.sort_by_key(|f| f.0);
        let of_file = |(&file, said): (&u32, &Vec<Said>)| {
            let said = said.iter().map(move |s| (Loc { file, line: s.from, col: 0 }, s.file, s.line));
            said.collect::<Vec<_>>()
        };
        files.into_iter().flat_map(of_file).collect()
    }

    /// The place `loc` is said to be.
    pub fn place(&self, loc: Loc) -> Loc {
        let Some(of_file) = self.0.get(&loc.file) else { return loc };
        match of_file.partition_point(|s| s.from <= loc.line).checked_sub(1).map(|i| of_file[i]) {
            Some(s) => Loc { file: s.file, line: s.line.saturating_add(loc.line - s.from), col: loc.col },
            None => loc,
        }
    }
}

/// The files of one compilation, by index.
#[derive(Debug, Default)]
pub struct SourceMap {
    pub files: Vec<SourceFile>,
    pub lines: Lines,
}

impl SourceMap {
    pub fn add(&mut self, name: String, path: Option<PathBuf>, text: Rc<str>) -> u32 {
        self.files.push(SourceFile { name, path, text, system: false, said: false });
        self.files.len() as u32 - 1
    }

    /// The file of a name that `#line` gives, one of the system or not.
    /// (`within` is the one it gives it in, which has it often.)
    pub fn said(&mut self, name: String, system: bool, within: u32) -> u32 {
        let known =
            |(i, f): (usize, &SourceFile)| (f.said || i == within as usize) && f.name == name && f.system == system;
        self.files.iter().enumerate().position(known).map(|i| i as u32).unwrap_or_else(|| {
            let path = (!name.starts_with('<')).then(|| PathBuf::from(&name));
            self.files.push(SourceFile { name, path, text: Rc::from(""), system, said: true });
            self.files.len() as u32 - 1
        })
    }

    /// The name of the file `loc` is said to be in, and the line there.
    pub fn place(&self, loc: Loc) -> (&str, u32) {
        let loc = self.lines.place(loc);
        (self.files.get(loc.file as usize).map_or("", |f| f.name.as_str()), loc.line)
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
        let (file, line) = map.place(loc);
        let source = map.line(loc).map(|s| s.to_string());
        Diagnostic { severity, message: message.into(), file: file.to_string(), line, col: loc.col, source }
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
