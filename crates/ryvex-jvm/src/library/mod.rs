//! The class library: the classes of `java.lang` (and a few of
//! `java.util` and `java.io`) a program may use, written in the IR.
//!
//! Each class is a [`ClassSpec`]: its fields, and its methods with the
//! function that builds their body. A class is looked up by name when the
//! program first refers to it; a method the library lacks is an error at
//! the call that names it.
//!
//! - [`lang`]: `Object`, `Class`, `System`, `Enum`, `Record`, the
//!   interfaces (`Comparable`, `Runnable`, `Iterable`, those of
//!   `java.util.function`...).
//! - [`throwable`]: `Throwable` and the exceptions and errors.
//! - [`text`]: `String`, `StringBuilder`, `StringBuffer`, `Character`;
//!   [`charsets`]: text as bytes (`String.getBytes`).
//! - [`numbers`]: `Integer`, `Long`, `Double`, `Float`, `Boolean`, `Byte`,
//!   `Short`, `Number`.
//! - [`fp`]: floats and doubles as text (`Double.toString`).
//! - [`math`]: `Math` and `StrictMath`.
//! - [`io`]: `PrintStream`, for `System.out` and `System.err`.

mod charsets;
mod fp;
mod io;
mod lang;
mod math;
mod numbers;
mod text;
mod throwable;

use crate::runtime::Helper;
use crate::world::ClassSpec;

pub(crate) use charsets::charset_for_name;
pub(crate) use lang::ENUM_CONSTANTS;
pub(crate) use text::{ASCII, JOIN};

/// The functions of the runtime the library adds.
pub(crate) const HELPERS: &[&[Helper]] =
    &[text::HELPERS, charsets::HELPERS, fp::HELPERS, math::HELPERS, numbers::HELPERS];

/// The class `name` of the library, if it has it.
pub(crate) fn class(name: &str) -> Option<ClassSpec> {
    lang::class(name)
        .or_else(|| throwable::class(name))
        .or_else(|| text::class(name))
        .or_else(|| numbers::class(name))
        .or_else(|| math::class(name))
        .or_else(|| io::class(name))
}
