//! The classes of an installed JDK, read when a program names one that
//! neither it nor the class library has.
//!
//! A JDK keeps the class files of `java.base` in `jmods/java.base.jmod`:
//! four bytes (`JM`, a version) and then a ZIP archive, whose entries
//! `classes/<name>.class` are the classes. A JDK without `jmods` (a
//! runtime image made by `jlink`, and the builds of JDK 24 on that leave
//! them out, as Temurin does) has them in `lib/modules` only, a runtime
//! image that the module `jimage` reads: there a class is the resource
//! `/java.base/<name>.class`. The `jmods` are read when the JDK has them,
//! the runtime image otherwise. The file is opened at the first class asked
//! for, and a class is read and parsed when it is asked for: a program
//! that needs none costs nothing.
//!
//! Nothing of the JDK is in this crate or in what it is distributed
//! with: the classes are those of the JDK of whoever compiles a program,
//! and what is translated of them goes into that program's module, as it
//! would be loaded from that JDK when `java` runs the program.

use crate::classfile::{Class, parse_class};
use crate::jimage::Image;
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

/// The classes of `java.base`, each parsed at the first use.
struct Module {
    classes: Classes,
    parsed: Vec<OnceCell<Result<Class, Error>>>,
    release: u32,
}

/// Where the classes are: a class is numbered by its entry in the module
/// file, or by its slot in the runtime image.
enum Classes {
    Jmod { bytes: Vec<u8>, entries: Vec<jar::Entry>, by_name: HashMap<String, usize> },
    Image(Image),
}

impl Jdk {
    /// The JDK installed in `home` (the directory that has `bin`, and
    /// `jmods` or `lib/modules`). Nothing is read yet.
    pub fn new(home: impl Into<PathBuf>) -> Jdk {
        Jdk { home: home.into(), module: OnceCell::new() }
    }

    /// The JDK of this machine: the one the `javac` of the `PATH` is in,
    /// which is the one that most likely compiled the program, or else
    /// the one `JAVA_HOME` names: the first that has `jmods` or
    /// `lib/modules`.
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
        homes
            .into_iter()
            .find(|d| d.join("jmods/java.base.jmod").is_file() || d.join("lib/modules").is_file())
            .map(Jdk::new)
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
        match &self.module()?.classes {
            Classes::Jmod { by_name, .. } => Ok(by_name.get(name).copied()),
            Classes::Image(image) => image.find(&format!("/java.base/{name}.class")),
        }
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
            let (name, bytes) = module.classes.bytes(index)?;
            parse_class(&bytes).map_err(|e| Error::new(format!("{name} of the JDK: {e}")))
        });
        parsed.as_ref().map_err(Clone::clone)
    }
}

impl Classes {
    /// The name of the class `index` (its entry or its path) and its
    /// bytes.
    fn bytes(&self, index: usize) -> Result<(String, Vec<u8>), Error> {
        match self {
            Classes::Jmod { bytes, entries, .. } => {
                let entry = &entries[index];
                Ok((entry.name.clone(), jar::contents(&bytes[4..], entry)?))
            }
            Classes::Image(image) => {
                let Some(location) = image.location(index)? else {
                    return Err(Error::new(format!("{}: no resource in the slot {index}", image.name())));
                };
                Ok((image.path(&location)?, image.resource(&location)?))
            }
        }
    }
}

impl Module {
    /// The classes of `java.base`: those of `jmods/java.base.jmod`, or
    /// else those of `lib/modules`.
    fn read(home: &Path) -> Result<Module, Error> {
        let path = home.join("jmods/java.base.jmod");
        let (classes, count) = match std::fs::read(&path) {
            Ok(bytes) => Module::jmod(&path, bytes)?,
            Err(_) if home.join("lib/modules").is_file() => {
                let image = Image::open(&home.join("lib/modules"))?;
                let count = image.len();
                (Classes::Image(image), count)
            }
            Err(e) => {
                return Err(Error::new(format!(
                    "cannot read {}: {e} (and there is no lib/modules either)",
                    path.display()
                )));
            }
        };
        let mut module = Module { classes, parsed: (0..count).map(|_| OnceCell::new()).collect(), release: 0 };
        let object = match &module.classes {
            Classes::Jmod { by_name, .. } => by_name.get("java/lang/Object").copied(),
            Classes::Image(image) => image.find("/java.base/java/lang/Object.class")?,
        };
        let Some(object) = object else {
            let file = match &module.classes {
                Classes::Jmod { .. } => path.display().to_string(),
                Classes::Image(image) => image.name().to_string(),
            };
            return Err(Error::new(format!("{file} has no java.lang.Object")));
        };
        let (_, object) = module.classes.bytes(object)?;
        if object.len() < 8 {
            return Err(Error::new("java.lang.Object of the JDK is not a class file"));
        }
        // The major version of a class file is the release and 44.
        module.release = (u32::from(object[6]) << 8 | u32::from(object[7])).saturating_sub(44);
        Ok(module)
    }

    /// The classes of a module file, and their number.
    fn jmod(path: &Path, bytes: Vec<u8>) -> Result<(Classes, usize), Error> {
        let shown = path.display();
        if bytes.len() < 4 || bytes[..2] != *b"JM" {
            return Err(Error::new(format!("{shown} is not a module file (it does not start with JM)")));
        }
        let mut entries = jar::entries(&bytes[4..]).map_err(|e| Error::new(format!("{shown}: {e}")))?;
        entries.retain(|e| e.name.starts_with("classes/") && e.name.ends_with(".class"));
        let by_name = (entries.iter().enumerate())
            .map(|(i, e)| (e.name["classes/".len()..e.name.len() - ".class".len()].to_string(), i))
            .collect();
        let count = entries.len();
        Ok((Classes::Jmod { bytes, entries, by_name }, count))
    }
}
