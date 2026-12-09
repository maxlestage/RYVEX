//! Java bytecode to the IR: class files and archives become one module
//! that runs without a JVM.
//!
//! ```no_run
//! let bytes = std::fs::read("Hello.class").unwrap();
//! let class = ryvex_jvm::parse_class(&bytes).unwrap();
//! let name = class.name.clone();
//! let module = ryvex_jvm::import(&[class], &name, &ryvex_jvm::Options::default()).unwrap();
//! # let _ = module;
//! ```
//!
//! An archive names its main class:
//!
//! ```no_run
//! let jar = ryvex_jvm::read_jar(&std::fs::read("program.jar").unwrap()).unwrap();
//! let classes: Vec<_> = jar.classes.iter().map(|(_, bytes)| ryvex_jvm::parse_class(bytes).unwrap()).collect();
//! let main = jar.main_class.expect("the manifest has no Main-Class");
//! let module = ryvex_jvm::import(&classes, &main, &ryvex_jvm::Options::default()).unwrap();
//! # let _ = module;
//! ```
//!
//! [`parse_class`] reads a class file (JVMS 4) of Java 1.0.2 to 21,
//! [`read_jar`] the class files of an archive and the `Main-Class` of its
//! manifest. [`import`] translates the `main` of one class and all it
//! reaches: methods that are never called are not translated, so what
//! they use need not be supported. The module exports `main`, uses only
//! the `write` and `exit` system operations, and passes the verifier.
//!
//! # What is translated
//!
//! All the instructions of the JVM except `jsr`, `ret` (gone since Java
//! 6) and `invokedynamic` with a bootstrap method other than the ones
//! below. Arithmetic is that of the JVM (JVMS 6.5): wrapping integers,
//! masked shift counts, `ArithmeticException` on a zero divisor, the
//! smallest integer divided by -1, saturating conversions of floats, `%`
//! on floats, both orders of comparison with NaN. Arrays of every type
//! and of several dimensions, with their checks. Classes, interfaces with
//! default and static methods, abstract classes, inner and anonymous
//! classes, enums (with `values`, `valueOf`, `ordinal`, `switch`), records
//! (`toString`, `equals`, `hashCode`), `instanceof` and casts, static
//! initializers in the order of JVMS 5.5, exceptions with `finally`,
//! `try` with resources and suppressed exceptions. `invokedynamic` for
//! lambdas and method references (`LambdaMetafactory.metafactory` and
//! `altMetafactory`), string concatenation (`StringConcatFactory`),
//! records (`ObjectMethods`) and `switch` over types and strings
//! (`SwitchBootstraps.typeSwitch`).
//!
//! The translation itself is described in `translate` (bytecode),
//! `world` (classes and the layout of objects) and `runtime` (memory,
//! types, exceptions).
//!
//! # The class library
//!
//! The classes of the JDK are not read: a small library is built in the
//! IR by this crate (`library`). It has `Object`, `Class` (`getName`,
//! `getSimpleName`), `String`, `StringBuilder`, `StringBuffer`,
//! `CharSequence`, `Character`, the boxes of the primitive types with
//! their caches, `Math` and `StrictMath` (exact operations only: `sqrt`,
//! `floor`, `ceil`, `rint`, `round`, `abs`, `min`, `max`, `signum`,
//! `floorDiv`, `floorMod`, the `Exact` family), `System` (`out`, `err`,
//! `exit`, `arraycopy`, `identityHashCode`, `lineSeparator`),
//! `PrintStream` (`print`, `println`, `flush`), `Objects`, `Enum`,
//! `Record`, `Throwable` and the usual exceptions and errors, and the
//! interfaces `Comparable`, `Runnable`, `Iterable`, `AutoCloseable` and
//! those of `java.util.function` (their abstract method only, not
//! `andThen` and the like).
//!
//! `Double.toString` and `Float.toString` give the shortest decimal that
//! reads back as the same number, the closest one if several are as
//! short, as the JDK does since Java 19 (R. Giulietti, "The Schubfach way
//! to render doubles", 2020).
//!
//! # What is refused
//!
//! A class, a method or a field that neither the program nor the library
//! has is an error of [`import`] that names it and the instruction that
//! uses it:
//!
//! ```text
//! Main.main([Ljava/lang/String;)V at 9: java.lang.Math.pow(DD)D is not in the class library
//! ```
//!
//! So are native methods, and the bootstrap methods not listed above.
//! Notably absent: the collections of `java.util`, `String.format` and
//! `split`, `Math.pow`, `exp`, `log` and the trigonometric functions
//! (their results could not be those of the JDK bit for bit without its
//! algorithms), `Double.parseDouble`, input (`System.in`), files,
//! threads, reflection, and `switch` patterns over enum constants or
//! primitive values (`SwitchBootstraps.enumSwitch`).
//!
//! # Differences from a JVM
//!
//! - Memory is never reclaimed: objects come from
//!   [`Options::heap_bytes`] bytes of static data, in the order they are
//!   made. When they run out the program writes `Exception in thread
//!   "main" java.lang.OutOfMemoryError: Java heap space` and ends with
//!   status 1; the error cannot be caught. The heap is zeros that no
//!   file holds: the system gives its pages as the program touches them.
//! - An uncaught exception is printed as `java` prints it, with its
//!   causes and the exceptions it suppressed (not those they suppressed
//!   in turn), but without the lines of the stack trace;
//!   `printStackTrace` likewise, and `getStackTrace` is absent.
//! - A recursion that is too deep ends the program with a fault, not a
//!   `StackOverflowError`.
//! - The `String[]` of `main` is empty.
//! - Strings are UTF-16, as in Java; output is always UTF-8, an unpaired
//!   surrogate being written as `?`. `System.out` is not buffered.
//! - The case and the classes of characters (`toUpperCase`,
//!   `Character.isLetter`, the digits of `Integer.parseInt`...) are known
//!   for ASCII only: on a character above U+007F these methods throw an
//!   `UnsupportedOperationException` rather than give a wrong answer.
//! - `Object.hashCode` and `System.identityHashCode` are derived from the
//!   address of the object: stable, but not the numbers of a JVM (which
//!   vary from run to run). So is the default `toString`.
//! - A `NullPointerException` has no message (the "helpful" messages of
//!   Java 14 name bytecode details).
//! - There is one thread: `synchronized` only checks its operand.
//! - Class files are not verified (JVMS 4.10): code that `javac` would not
//!   produce is either refused or translated as written.

mod bytecode;
pub mod classfile;
mod descriptor;
mod emit;
mod indy;
pub mod jar;
mod library;
mod runtime;
mod translate;
mod world;

pub use classfile::{Class, parse_class};
pub use jar::{Jar, read_jar};

use std::fmt;

/// An error: a malformed class file or archive, or something the program
/// uses that RYVEX does not support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Error {
        Error { message: message.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// How to translate a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The bytes of the heap, at most [`MAX_HEAP_BYTES`]: all the memory
    /// the objects of a run may take, as nothing is reclaimed. They are
    /// zeros no file holds, reserved when the program starts. 256 MiB
    /// unless set.
    pub heap_bytes: u64,
}

/// The largest heap: 1 GiB. The code of x86-64 reaches data within 2 GiB.
pub const MAX_HEAP_BYTES: u64 = 1 << 30;

impl Default for Options {
    fn default() -> Options {
        Options { heap_bytes: 256 << 20 }
    }
}

/// Translates classes into one module whose `main` runs
/// `main_class.main(String[])` and returns the status of the program.
///
/// `classes` are those of the program, in any order; `main_class` is in
/// either form (`pkg.Main` or `pkg/Main`). An error names what the program
/// uses that is not supported: the method, the offset of the instruction
/// and the reason.
pub fn import(classes: &[Class], main_class: &str, options: &Options) -> Result<ryvex_ir::Module, Error> {
    if options.heap_bytes > MAX_HEAP_BYTES {
        let bytes = options.heap_bytes;
        return Err(Error::new(format!("a heap of {bytes} bytes is not supported (at most {MAX_HEAP_BYTES})")));
    }
    let main_class = main_class.replace('.', "/");
    let w = world::World::new(classes, options)?;
    let class = w.class(&main_class)?;
    w.request("main", move |w| runtime::main_fn(w, &class));
    w.run()?;
    let module = w.finish()?;
    ryvex_ir::verify::module(&module)
        .map_err(|e| Error::new(format!("ryvex-jvm built a module that is not valid: {e}")))?;
    Ok(module)
}
