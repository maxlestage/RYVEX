//! The classes of an installed JDK, read when a program names one that
//! neither it nor the class library has.
//!
//! A JDK keeps the class files of `java.base` in `jmods/java.base.jmod`:
//! four bytes (`JM`, a version) and then a ZIP archive, whose entries
//! `classes/<name>.class` are the classes. The file is read at the first
//! class asked for, and a class is parsed when it is asked for: a program
//! that needs none costs nothing.
//!
//! Nothing of the JDK is in this crate or in what it is distributed
//! with: the classes are those of the JDK of whoever compiles a program,
//! and what is translated of them goes into that program's module, as it
//! would be loaded from that JDK when `java` runs the program.
//!
//! A JDK without `jmods` (a runtime image made by `jlink`, some
//! distributions from JDK 24 on) keeps its classes in `lib/modules`, a
//! format this module does not read: such a JDK is refused with a message
//! that says so.

use crate::classfile::{Class, parse_class};
use crate::{Error, jar};
use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The releases whose classes the substitutions of `subst` were written
/// for and are tested with.
pub const SUPPORTED_RELEASES: [u32; 2] = [21, 25];

/// An installed JDK.
pub struct Jdk {
    home: PathBuf,
    module: OnceCell<Result<Module, Error>>,
}

/// The archive of `java.base`.
struct Module {
    bytes: Vec<u8>,
    entries: Vec<jar::Entry>,
    by_name: HashMap<String, usize>,
    parsed: Vec<OnceCell<Result<Class, Error>>>,
    release: u32,
}

impl Jdk {
    /// The JDK installed in `home` (the directory that has `bin` and
    /// `jmods`). Nothing is read yet.
    pub fn new(home: impl Into<PathBuf>) -> Jdk {
        Jdk { home: home.into(), module: OnceCell::new() }
    }

    /// The JDK of this machine: the one the `javac` of the `PATH` is in,
    /// which is the one that most likely compiled the program, or else
    /// the one `JAVA_HOME` names. Of the two, one whose classes can be
    /// read (it has `jmods`) is preferred to one that only says why not.
    pub fn find() -> Option<Jdk> {
        let of_javac = std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path).find_map(|dir| {
                // `javac` is often a link to the one of the JDK.
                let javac = std::fs::canonicalize(dir.join("javac")).ok()?;
                Some(javac.parent()?.parent()?.to_path_buf())
            })
        });
        let homes: Vec<PathBuf> =
            of_javac.into_iter().chain(std::env::var_os("JAVA_HOME").map(PathBuf::from)).collect();
        let readable = homes.iter().find(|d| d.join("jmods/java.base.jmod").is_file());
        readable.or_else(|| homes.iter().find(|d| d.join("lib/modules").is_file())).map(Jdk::new)
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    fn module(&self) -> Result<&Module, Error> {
        self.module.get_or_init(|| Module::read(&self.home)).as_ref().map_err(Clone::clone)
    }

    /// The feature release of the JDK (21 for JDK 21.0.3): from the
    /// version of the class file of `java.lang.Object`.
    pub fn release(&self) -> Result<u32, Error> {
        Ok(self.module()?.release)
    }

    /// The number of the class `name` (`java/util/ArrayList`) in this JDK,
    /// if `java.base` has it.
    pub(crate) fn index(&self, name: &str) -> Result<Option<usize>, Error> {
        Ok(self.module()?.by_name.get(name).copied())
    }

    /// Whether the classes of this JDK can be used: an error says why
    /// not (they cannot be read, or are of a release the substitutions
    /// were not written for).
    pub fn usable(&self) -> Result<(), Error> {
        let release = self.module()?.release;
        if SUPPORTED_RELEASES.contains(&release) {
            return Ok(());
        }
        Err(Error::new(format!(
            "the JDK in {} is JDK {release}, and only the classes of JDK {} and JDK {} are used \
             (those the substitutions were written for and are tested with)",
            self.home.display(),
            SUPPORTED_RELEASES[0],
            SUPPORTED_RELEASES[1]
        )))
    }

    /// The class of a number [`Jdk::index`] gave.
    pub(crate) fn class(&self, index: usize) -> Result<&Class, Error> {
        let module = self.module()?;
        let parsed = module.parsed[index].get_or_init(|| {
            let entry = &module.entries[index];
            let bytes = jar::contents(&module.bytes[4..], entry)?;
            parse_class(&bytes).map_err(|e| Error::new(format!("{} of the JDK: {e}", entry.name)))
        });
        parsed.as_ref().map_err(Clone::clone)
    }
}

impl Module {
    fn read(home: &Path) -> Result<Module, Error> {
        let path = home.join("jmods/java.base.jmod");
        let shown = path.display();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) if home.join("lib/modules").is_file() => {
                return Err(Error::new(format!(
                    "the JDK in {} has no jmods/java.base.jmod: its classes are in lib/modules only, \
                     which is not read; install the jmods of this JDK or name another one",
                    home.display()
                )));
            }
            Err(e) => return Err(Error::new(format!("cannot read {shown}: {e}"))),
        };
        if bytes.len() < 4 || bytes[..2] != *b"JM" {
            return Err(Error::new(format!("{shown} is not a module file (it does not start with JM)")));
        }
        let mut entries = jar::entries(&bytes[4..]).map_err(|e| Error::new(format!("{shown}: {e}")))?;
        entries.retain(|e| e.name.starts_with("classes/") && e.name.ends_with(".class"));
        let by_name = (entries.iter().enumerate())
            .map(|(i, e)| (e.name["classes/".len()..e.name.len() - ".class".len()].to_string(), i))
            .collect();
        let mut module =
            Module { parsed: entries.iter().map(|_| OnceCell::new()).collect(), bytes, entries, by_name, release: 0 };
        let Some(&object) = module.by_name.get("java/lang/Object") else {
            return Err(Error::new(format!("{shown} has no java.lang.Object")));
        };
        let object = jar::contents(&module.bytes[4..], &module.entries[object])?;
        // The major version of a class file is the release and 44.
        module.release = (u32::from(object[6]) << 8 | u32::from(object[7])).saturating_sub(44);
        Ok(module)
    }
}
