//! What is put in the place of the bytecode of the JDK.
//!
//! A class the program names is looked for in the program, then in the
//! class library of this crate (`library`), then in `java.base` of the
//! JDK (`jdk`). The classes of the library are therefore the first
//! substitution table: `String`, `StringBuilder`, the boxes, `Math`,
//! `Throwable` and the others listed in the documentation of the crate
//! are never read from the JDK. A static method that such a class lacks
//! is taken from the bytecode of the JDK (`World::jdk_static`). An
//! instance method it lacks is taken from the JDK only for the final
//! classes of [`jdk_instance`], whose fields that bytecode does not read
//! directly; for the others it is an error, as it could not read the
//! fields of the class of the library.
//!
//! This module is the second table, for the classes that are read from
//! the JDK: the methods whose bytecode cannot be translated as it is
//! (native methods, reflection, the access to memory of
//! `jdk.internal.misc.Unsafe`) and those of [`method`] are given a body
//! written here, or are cut: a cut method is an error when the program
//! can reach it, with the reason. A third, short table ([`of_a_runtime`])
//! does the same for the runtime of another language that a program
//! brings as class files.

use crate::emit::{Fb, V};
use crate::world::Gen;
use ryvex_ir::Type::{I8, I16, I32, I64, Ptr};

pub(crate) enum Subst {
    /// The body, built as those of the library.
    Native(Gen),
    /// Not supported, and why.
    Cut(&'static str),
}

use Subst::{Cut, Native};

const BI_FUNCTION: &str = "Ljava/util/function/BiFunction;";
const LOCALE_CHAR: &str = "(Ljava/util/Locale;)C";
const FORK_JOIN_TASK: &str = "java/util/concurrent/ForkJoinTask";

/// The static fields of the JDK that have their value here, without the
/// initializer of their class: where the elements of an array start and
/// how far apart they are, which `jdk.internal.misc.Unsafe` asks of the
/// virtual machine. The methods that would use them are cut; the sort of
/// JDK 25 passes them to methods that do not.
pub(crate) fn static_int(class: &str, name: &str) -> Option<i64> {
    let (ty, what) = name.strip_prefix("ARRAY_").filter(|_| class == "jdk/internal/misc/Unsafe")?.split_once('_')?;
    let size = match ty {
        "BOOLEAN" | "BYTE" => 1,
        "CHAR" | "SHORT" => 2,
        "INT" | "FLOAT" => 4,
        "LONG" | "DOUBLE" | "OBJECT" => 8,
        _ => return None,
    };
    match what {
        "BASE_OFFSET" => Some(crate::world::ARRAY_DATA as i64),
        "INDEX_SCALE" => Some(size),
        _ => None,
    }
}

/// The static fields of the classes of the library that the bytecode of
/// the JDK reads, with their value, where the JDK sets them in an
/// initializer that is not run here (see [`World::companion`]).
///
/// - `String.COMPACT_STRINGS`: true, as in `java` without options; the
///   code of the JDK then makes strings of Latin-1 when it can, which the
///   class library takes (`String(byte[], byte)`).
///
/// [`World::companion`]: crate::world::World::companion
pub(crate) fn library_static(class: &str, name: &str) -> Option<i64> {
    match (class, name) {
        ("java/lang/String", "COMPACT_STRINGS") => Some(1),
        _ => None,
    }
}

/// Whether an instance method the final class `class` of the library
/// lacks is taken from the bytecode of the JDK (see
/// [`World::jdk_instance`]): for the text and the boxes, whose methods
/// of the JDK often only call others. Those of `Class`, `System` or
/// `Locale` read what the virtual machine keeps.
///
/// [`World::jdk_instance`]: crate::world::World::jdk_instance
pub(crate) fn jdk_instance(class: &str) -> bool {
    matches!(
        class.strip_prefix("java/lang/"),
        Some(
            "String"
                | "StringBuilder"
                | "StringBuffer"
                | "Character"
                | "Boolean"
                | "Byte"
                | "Short"
                | "Integer"
                | "Long"
                | "Float"
                | "Double"
        )
    )
}

/// Whether the bytecode of the JDK may read the static fields the JDK
/// gives the class `class` of the library and the library has not, set
/// by the initializer of the JDK (see [`World::companion`]): the classes
/// whose initializer only computes numbers. That of `String`, for one,
/// makes objects that read the fields of the strings of the JDK.
///
/// [`World::companion`]: crate::world::World::companion
pub(crate) fn companion(class: &str) -> bool {
    matches!(class, "java/lang/Math" | "java/lang/StrictMath")
}

/// The substitutions in the classes of a program: those of the runtime
/// of a language other than Java that it brings on its class path.
pub(crate) fn of_a_runtime(class: &str, name: &str, desc: &str) -> Option<Subst> {
    match (class, name, desc) {
        // Kotlin names the method that was given null from the trace of
        // the stack, which has no elements here: the message names the
        // parameter only.
        (
            "kotlin/jvm/internal/Intrinsics",
            "createParameterIsNullExceptionMessage",
            "(Ljava/lang/String;)Ljava/lang/String;",
        ) => Some(Subst::Native(|f| {
            f.ret(f.h("str_concat", &[f.lit("Parameter specified as non-null is null: parameter "), f.param(0)]))
        })),
        // Where a coroutine stands, for the traces of a debugger: read by
        // reflection from an annotation; none is the answer for "not known".
        (
            "kotlin/coroutines/jvm/internal/DebugMetadataKt",
            "getStackTraceElement",
            "(Lkotlin/coroutines/jvm/internal/BaseContinuationImpl;)Ljava/lang/StackTraceElement;",
        ) => Some(Subst::Native(|f| f.ret(f.null()))),
        _ => None,
    }
}

/// Whether the instance field `name` of the class `class` of the library
/// holds what the field of that name holds in the JDK, so that the
/// bytecode the JDK has for the class may read it: the value of a box.
pub(crate) fn same_field(class: &str, name: &str) -> bool {
    const BOXES: [&str; 8] = ["Boolean", "Byte", "Character", "Short", "Integer", "Long", "Float", "Double"];
    name == "value" && class.strip_prefix("java/lang/").is_some_and(|c| BOXES.contains(&c))
}

/// The methods of the library that are left out when a JDK is behind
/// it, whose own method then answers: those the library only has for
/// ASCII (the classes and the case of characters).
pub(crate) fn left_to_the_jdk(class: &str, name: &str, desc: &str) -> bool {
    class == "java/lang/Character"
        && matches!(
            (name, desc),
            (
                "isDigit"
                    | "isLetter"
                    | "isLetterOrDigit"
                    | "isAlphabetic"
                    | "isUpperCase"
                    | "isLowerCase"
                    | "isWhitespace"
                    | "toUpperCase"
                    | "toLowerCase",
                "(C)Z" | "(I)Z" | "(C)C" | "(I)I"
            ) | ("getNumericValue", "(C)I")
                | ("digit", "(CI)I")
        )
}

/// The interfaces through which the classes of the JDK reach into one
/// another (`jdk.internal.access`): `JavaLangAccess`, which the `System`
/// of the JDK sets up, and `JavaUtilCollectionAccess`, which
/// `ImmutableCollections` does. `SharedSecrets` gives null for them here;
/// a call of one of their methods is made a call of the static method
/// that does its work, without the receiver, and any other method of
/// them is refused where it is called. Gives the class and the method.
pub(crate) fn shared_secret(class: &str, name: &str, desc: &str) -> Option<Option<(&'static str, &'static str)>> {
    Some(match (class, name, desc) {
        // `StringJoiner`, and so `Collectors.joining`.
        ("jdk/internal/access/JavaLangAccess", "join", crate::library::JOIN) => Some(("java/lang/String", "join")),
        // The digits of `BigDecimal` (JDK 25), of `HexFormat`.
        (
            "jdk/internal/access/JavaLangAccess",
            "newStringNoRepl" | "uncheckedNewStringNoRepl",
            crate::library::ASCII,
        ) => Some(("java/lang/String", "$ascii")),
        // The digits of `Double.toString` and of formats (JDK 25).
        ("jdk/internal/access/JavaLangAccess", "uncheckedGetUTF16Char", "([BI)C") => {
            Some(("java/lang/String", "$getUTF16Char"))
        }
        ("jdk/internal/access/JavaLangAccess", "uncheckedPutCharUTF16", "([BII)V") => {
            Some(("java/lang/String", "$putUTF16Char"))
        }
        // `EnumMap` and `EnumSet`.
        ("jdk/internal/access/JavaLangAccess", "getEnumConstantsShared", crate::library::ENUM_CONSTANTS) => {
            Some(("java/lang/Enum", "$constants"))
        }
        // `Stream.toList`.
        (
            "jdk/internal/access/JavaUtilCollectionAccess",
            "listFromTrustedArray" | "listFromTrustedArrayNullsAllowed",
            "([Ljava/lang/Object;)Ljava/util/List;",
        ) => Some((
            "java/util/ImmutableCollections",
            if name == "listFromTrustedArray" { "listFromTrustedArray" } else { "listFromTrustedArrayNullsAllowed" },
        )),
        ("jdk/internal/access/JavaLangAccess" | "jdk/internal/access/JavaUtilCollectionAccess", _, _) => None,
        _ => return None,
    })
}

/// Why the method `name` `desc` of `java.lang.Math` is refused, if it is,
/// with the classes of JDK `release`: `java` computes it with code of
/// the machine (an intrinsic of the virtual machine, on x86-64 those of
/// Intel's library), not with the bytecode of the JDK, which calls
/// `StrictMath` (fdlibm). The results differ in the last bit for some
/// arguments, in a few percent of them: `StrictMath`, whose results Java
/// defines bit for bit, is supported, and so are the other methods of
/// `Math`, which are those of `StrictMath` in `java` too.
pub(crate) fn machine_math(class: &str, name: &str, desc: &str, release: u32) -> Option<&'static str> {
    if class != "java/lang/Math" {
        return None;
    }
    match (name, desc) {
        ("sin" | "cos" | "tan" | "exp" | "log" | "log10", "(D)D") | ("pow", "(DD)D") => Some(
            "java computes it with code of the machine, whose results differ in the last bit from those of \
             StrictMath (fdlibm) for some arguments; StrictMath has the same function, with the results Java defines",
        ),
        ("cbrt" | "tanh", "(D)D") if release >= 25 => Some(
            "java 25 computes it with code of the machine, whose results differ in the last bit from those of \
             StrictMath (fdlibm) for some arguments; StrictMath has the same function, with the results Java defines",
        ),
        _ => None,
    }
}

/// The classes of the JDK whose initializer is cut, because it asks the
/// virtual machine for things there is no answer to here (the layout of
/// arrays in memory, system properties, the archive of shared classes).
/// Their static fields, constants apart, are then never set: a method
/// that reads or writes one is an error when the program can reach it,
/// whatever the release of the JDK, so that the cut cannot be seen.
///
/// - `jdk.internal.util.ArraysSupport`: only `mismatch` and the hash
///   codes of strings read its fields; `newLength`, which every
///   collection that grows calls, does not.
///
/// - `jdk.internal.misc.Unsafe`: only the sizes of arrays have a value
///   ([`static_int`]); `getUnsafe` gives null, every other method is cut.
const NO_INITIALIZER: &[&str] = &["jdk/internal/util/ArraysSupport", "jdk/internal/misc/Unsafe"];

pub(crate) fn no_initializer(class: &str) -> bool {
    NO_INITIALIZER.contains(&class)
}

/// The classes of the JDK no object of which is made, and why: where the
/// bytecode makes one, the program ends with the reason.
///
/// - The tasks of `DualPivotQuicksort`: `Arrays.sort` sorts in the
///   calling thread and never makes one; `Arrays.parallelSort` does.
/// - Every task of `java.util.concurrent` (`ForkJoinTask`) but those of
///   `BigInteger`, which runs them in the calling thread unless it
///   multiplies in parallel: a sequential stream makes none, a parallel
///   one does.
/// - `java.text.DecimalFormat`: a format makes one for a locale other
///   than `Locale.US`, from the locale data of the JDK.
pub(crate) fn no_instances(class: &crate::world::ClassInfo) -> Option<&'static str> {
    match class.name.as_str() {
        "java/util/DualPivotQuicksort$Sorter"
        | "java/util/DualPivotQuicksort$Merger"
        | "java/util/DualPivotQuicksort$RunMerger" => Some("sorting in several threads (Arrays.parallelSort)"),
        // Run in the calling thread (see `RecursiveOp.forkOrInvoke`).
        "java/math/BigInteger$RecursiveOp$RecursiveMultiply" | "java/math/BigInteger$RecursiveOp$RecursiveSquare" => {
            None
        }
        "java/text/DecimalFormat" => {
            Some("the locale data of the JDK (java.text): a format in a locale other than Locale.US")
        }
        _ if class.supers.iter().any(|s| s.name == "java/util/concurrent/ForkJoinTask") => {
            Some("the tasks of java.util.concurrent (ForkJoinTask), which run in several threads: parallel streams")
        }
        _ => None,
    }
}

/// The classes of the JDK whose initializer only reads system
/// properties that are not set in a `java` started without options, or
/// what only a refused way uses: it is cut, and their static fields keep
/// the zeros they start with, which is what that initializer would have
/// stored, or what nothing reads.
///
/// - `java.util.Arrays$LegacyMergeSort`: `userRequested`, from the
///   property `java.util.Arrays.useLegacyMergeSort`.
///
/// - `java.math.BigInteger$RecursiveOp`: the depth down to which a
///   product is split between threads, from the number of processors,
///   which only `parallelMultiply` reads, and it is refused. Its
///   superclass, a task of `java.util.concurrent` whose initializer
///   asks `Unsafe`, is not initialized either: the tasks run in the
///   calling thread (see `forkOrInvoke` in [`method`]).
///
/// - `java.util.Tripwire` and `java.util.stream.Tripwire`: `ENABLED`,
///   from the property `org.openjdk.java.util.stream.tripwire`; their
///   `trip`, which reports through a logger, is then never called.
const ZERO_INITIALIZER: &[&str] = &[
    "java/util/Arrays$LegacyMergeSort",
    "java/math/BigInteger$RecursiveOp",
    "java/util/Tripwire",
    "java/util/stream/Tripwire",
];

/// Whether nothing is run before the first use of the class `class` of
/// the JDK: not its initializer, and not those of its superclasses.
pub(crate) fn zero_initializer(class: &str) -> bool {
    ZERO_INITIALIZER.contains(&class)
}

/// What stands for the method `name` `desc` of the class `class` of the
/// JDK, if not its bytecode.
pub(crate) fn method(class: &str, name: &str, desc: &str) -> Option<Subst> {
    Some(match (class, name, desc) {
        (_, "<clinit>", _) if ZERO_INITIALIZER.contains(&class) => Native(|f| f.ret_void()),
        (_, "<clinit>", _) if no_initializer(class) => Native(|f| f.ret_void()),
        // The products and squares of large numbers in `BigInteger` are
        // tasks of `java.util.concurrent`, run in the calling thread unless
        // `parallelMultiply` asks for several: `invoke` runs one there, and
        // `join` gives its result; there is nothing else to wait for.
        ("java/math/BigInteger$RecursiveOp", "forkOrInvoke", "()Ljava/util/concurrent/RecursiveTask;") => Native(|f| {
            let this = f.param(0);
            f.if_(f.get(this, "java/math/BigInteger$RecursiveOp", "parallel").ne(0), || {
                f.unsupported("multiplying in several threads (BigInteger.parallelMultiply)")
            });
            f.scall(FORK_JOIN_TASK, "invoke", "()Ljava/lang/Object;", &[this]);
            f.ret(this)
        }),
        (FORK_JOIN_TASK, "invoke", "()Ljava/lang/Object;") => Native(|f| {
            let this = f.param(0);
            f.vcall(FORK_JOIN_TASK, "exec", "()Z", &[this]);
            f.put(this, FORK_JOIN_TASK, "status", f.i32(i32::MIN as i64));
            f.ret(f.vcall(FORK_JOIN_TASK, "getRawResult", "()Ljava/lang/Object;", &[this]))
        }),
        (FORK_JOIN_TASK, "join", "()Ljava/lang/Object;") => Native(|f| {
            let this = f.param(0);
            f.if_(f.get(this, FORK_JOIN_TASK, "status").sge(0), || {
                f.unsupported("waiting for a task of java.util.concurrent that has not run (ForkJoinTask.join)")
            });
            f.ret(f.vcall(FORK_JOIN_TASK, "getRawResult", "()Ljava/lang/Object;", &[this]))
        }),
        // What waits for a task that another thread runs: the tasks of
        // `BigInteger` reach it through a table (`get`, as `Supplier.get`).
        (FORK_JOIN_TASK, "awaitDone" | "get", _) => {
            Native(|f| f.unsupported("waiting for a task of java.util.concurrent (ForkJoinTask)"))
        }
        // The threads of `java.util.concurrent`: what a parallel stream or
        // sort runs in, which a sequential one reaches without running.
        ("java/util/concurrent/ForkJoinPool", _, _) => {
            Native(|f| f.unsupported("the pool of threads of java.util.concurrent (ForkJoinPool): parallel streams"))
        }
        // The evaluation of each operation of a stream in parallel, which
        // a sequential stream reaches through a table without calling it.
        _ if class.starts_with("java/util/stream/")
            && matches!(name, "opEvaluateParallel" | "opEvaluateParallelLazy" | "evaluateParallel") =>
        {
            Native(|f| f.unsupported("parallel streams (java.util.stream): a program has one thread"))
        }
        ("java/util/Tripwire" | "java/util/stream/Tripwire", "trip", _) => {
            Native(|f| f.unsupported("the tripwire of java.util.stream"))
        }
        // The checks of indices: the JDK formats their messages with
        // `String.format`. With a formatter of exceptions (the last
        // argument) other than the default they are not supported.
        ("jdk/internal/util/Preconditions", "checkIndex", "(IILjava/util/function/BiFunction;)I") => Native(|f| {
            default_formatter(f, 2);
            check_index(f)
        }),
        ("jdk/internal/util/Preconditions", "checkFromToIndex", "(IIILjava/util/function/BiFunction;)I") => {
            Native(|f| {
                default_formatter(f, 3);
                check_from_to(f)
            })
        }
        ("jdk/internal/util/Preconditions", "checkFromIndexSize", "(IIILjava/util/function/BiFunction;)I") => {
            Native(|f| {
                default_formatter(f, 3);
                check_from_size(f)
            })
        }
        // `HashMap` orders the keys of a crowded bucket by `compareTo`
        // when their class is `C implements Comparable<C>`, which it
        // finds by reflection. The classes of the library that are known
        // here; another class that is `Comparable` cannot be told.
        ("java/util/HashMap", "comparableClassFor", "(Ljava/lang/Object;)Ljava/lang/Class;") => Native(|f| {
            let x = f.param(0);
            f.if_(f.h("instanceof", &[x, f.class_ptr("java/lang/Comparable")]).eq(0), || f.ret(f.null()));
            let class = x.load(Ptr, 0);
            for known in SELF_COMPARABLE {
                f.if_(class.eq(f.class_ptr(known)), || f.ret(class));
            }
            f.unsupported("a HashMap bucket of many keys of a Comparable class that is not of java.lang");
        }),
        // The hash of the bytes of a `String` of the JDK, which asks
        // `JavaLangAccess`: the strings here are not made of bytes, and
        // nothing calls it.
        ("jdk/internal/util/ArraysSupport", "utf16hashCode" | "hashCodeOfUTF16", _) => {
            Native(|f| f.unsupported("the hash code of the bytes of a string (ArraysSupport)"))
        }
        // The archive of shared classes: there is none, which is what
        // these answer in a JVM started without one.
        ("jdk/internal/misc/CDS", "initializeFromArchive", "(Ljava/lang/Class;)V") => Native(|f| f.ret_void()),
        ("jdk/internal/misc/CDS", "getRandomSeedForDumping", "()J") => Native(|f| f.ret(f.i64(0))),
        (_, "<clinit>", _) if class == "jdk/internal/misc/CDS" => Native(|f| f.ret_void()),
        ("jdk/internal/misc/CDS", _, _) => Cut("the archive of shared classes (jdk.internal.misc.CDS)"),
        // The fields serialization writes, which `BigInteger` and others
        // list in their initializer: their signature is an interned
        // string, which there is none of here, and nothing but
        // serialization asks for it (and `toString`, through a table).
        ("java/io/ObjectStreamField", "getSignature", "()Ljava/lang/String;") => {
            Native(|f| f.unsupported("the fields of serialization (java.io.ObjectStreamField.getSignature)"))
        }
        // Reflection is not supported, but for this: the class of the
        // arrays of a class is known when the program has such arrays.
        ("java/lang/reflect/Array", "newInstance", "(Ljava/lang/Class;I)Ljava/lang/Object;") => Native(|f| {
            f.null_check(f.param(0));
            let class = f.param(0).load(Ptr, crate::world::CLASS_ARRAY);
            f.if_(class.eq(0), || f.unsupported("Array.newInstance for a class no array of which is in the program"));
            f.ret(f.h("new_array", &[class, f.param(1)]))
        }),
        // The first place where two arrays differ: the JDK reads their
        // memory eight bytes at a time through `Unsafe`.
        ("jdk/internal/util/ArraysSupport", "mismatch", _) => Native(mismatch),
        ("jdk/internal/util/ArraysSupport", "vectorizedMismatch", _) => {
            Cut("the comparison of memory of jdk.internal.util.ArraysSupport")
        }
        // The JDK makes the array by reflection (`Array.newInstance`).
        ("java/util/Arrays", "copyOf", "([Ljava/lang/Object;ILjava/lang/Class;)[Ljava/lang/Object;") => {
            Native(|f| copy_of_range(f, f.i32(0), f.param(1), f.param(2)))
        }
        ("java/util/Arrays", "copyOfRange", "([Ljava/lang/Object;IILjava/lang/Class;)[Ljava/lang/Object;") => {
            Native(|f| {
                let (from, to) = (f.param(1), f.param(2));
                f.if_(from.sgt(to), || {
                    let sb = f.h("sb_new", &[]);
                    f.h("sb_long", &[sb, from.long()]);
                    f.h("sb_str", &[sb, f.lit(" > ")]);
                    f.h("sb_long", &[sb, to.long()]);
                    f.throw_new("java/lang/IllegalArgumentException", f.h("sb_string", &[sb]))
                });
                f.if_(from.slt(0) | from.sgt(f.len(f.param(0))), || {
                    f.throw_new("java/lang/ArrayIndexOutOfBoundsException", f.null())
                });
                copy_of_range(f, from, to - from, f.param(3))
            })
        }
        // Set by the initialisers of the JDK's own java.lang classes, which
        // are not used here: every getter would answer null.
        // Their methods are refused or made calls of static methods where
        // they are called (see [`shared_secret`]).
        (
            "jdk/internal/access/SharedSecrets",
            "getJavaLangAccess" | "getJavaUtilCollectionAccess",
            "()Ljdk/internal/access/JavaLangAccess;" | "()Ljdk/internal/access/JavaUtilCollectionAccess;",
        ) => Native(|f| f.ret(f.null())),
        ("jdk/internal/access/SharedSecrets", _, _) => {
            Cut("the access to the inside of java.lang of the JDK (jdk.internal.access.SharedSecrets)")
        }
        // Atomics, java.util.Random and everything concurrent end here:
        // every method of `Unsafe` is cut but the one that gives its
        // object, null here, which a class may keep without using it.
        ("jdk/internal/misc/Unsafe", "getUnsafe", "()Ljdk/internal/misc/Unsafe;") => Native(|f| f.ret(f.null())),
        // The two uses `DecimalDigits` of JDK 25 makes of it, for the
        // digits of numbers: a byte, and a unit of UTF-16 in two bytes in
        // the order of the machine (see `String.$putUTF16Char`).
        ("jdk/internal/util/DecimalDigits", "uncheckedPutCharLatin1", "([BII)V") => Native(|f| {
            let (bytes, index) = (f.param(0), f.param(1));
            f.null_check(bytes);
            f.if_(index.uge(f.len(bytes)), || f.unsupported("an index out of an array in DecimalDigits"));
            f.data(bytes).index(index, 1).store(0, f.param(2).trunc(I8));
            f.ret_void()
        }),
        ("jdk/internal/util/DecimalDigits", "uncheckedPutCharUTF16", "([BII)V") => Native(|f| {
            f.scall("java/lang/String", "$putUTF16Char", "([BII)V", &[f.param(0), f.param(1), f.param(2)]);
            f.ret_void()
        }),
        _ if class.starts_with("java/util/concurrent/atomic/") => {
            Cut("atomics (java.util.concurrent.atomic: java.util.Random) need the memory access behind the language \
             of the JDK (jdk.internal.misc.Unsafe)")
        }
        ("jdk/internal/misc/Unsafe", _, _) => Cut(
            "memory access behind the language (jdk.internal.misc.Unsafe: atomics, java.util.Random, java.util.concurrent)",
        ),
        // Areas that end in one of the two above, or in the locale data and
        // the reflection of the JDK, named here for a message that says so.
        // The symbols of numbers in formats (`java.util.Formatter`): those
        // of `Locale.US`, which are those of the other locales the class
        // library has (`ROOT`, `ENGLISH`), and the default locale here.
        ("java/util/Formatter", "getZero", LOCALE_CHAR) => Native(|f| f.ret(f.i32('0' as i64))),
        ("java/util/Formatter", "getDecimalSeparator", LOCALE_CHAR) => Native(|f| f.ret(f.i32('.' as i64))),
        ("java/util/Formatter", "getGroupingSeparator", LOCALE_CHAR) => Native(|f| f.ret(f.i32(',' as i64))),
        ("java/util/Formatter", "getMinusSign", LOCALE_CHAR) => Native(|f| f.ret(f.i32('-' as i64))),
        // The locale data itself, which a format reaches for the size of
        // the groups of digits in a locale other than `US` (`%,d` with
        // `Locale.ROOT`), and for dates and times (`%t`): the program ends
        // there, as only the text of the format tells.
        ("java/util/Formatter", "getDecimalFormatSymbols", _)
        | ("java/text/NumberFormat" | "java/text/DecimalFormatSymbols", "getInstance" | "getNumberInstance", _) => {
            Native(|f| {
                f.unsupported("the locale data of the JDK (java.text): a format in a locale other than Locale.US")
            })
        }
        ("sun/util/locale/provider/LocaleProviderAdapter", _, _) => {
            Native(|f| f.unsupported("the locale data of the JDK (sun.util.locale.provider)"))
        }
        // A charset keeps its aliases without a copy when the class loader
        // of its class is the one of the system, which the JDK asks the
        // class loaders: there are none here, and the array the charsets
        // of the JDK give is not changed afterwards.
        ("java/nio/charset/Charset", "<init>", "(Ljava/lang/String;[Ljava/lang/String;)V") => Native(|f| {
            const CHARSET: &str = "java/nio/charset/Charset";
            let (this, name, aliases) = (f.param(0), f.param(1), f.param(2));
            let list = f.var_of(aliases);
            f.if_(aliases.eq(0), || list.set(f.h("new_array", &[f.class_ptr("[Ljava/lang/String;"), f.i32(0)])));
            let standard = name.eq(f.lit("ISO-8859-1")) | name.eq(f.lit("US-ASCII")) | name.eq(f.lit("UTF-8"));
            f.if_(standard.not(), || {
                f.scall(CHARSET, "checkName", "(Ljava/lang/String;)V", &[name]);
                let i = f.var(I32);
                f.while_(
                    || i.get().slt(f.len(list.get())),
                    || {
                        let alias = f.data(list.get()).index(i.get(), 8).load(Ptr, 0);
                        f.scall(CHARSET, "checkName", "(Ljava/lang/String;)V", &[alias]);
                        i.add(1);
                    },
                );
            });
            f.put(this, CHARSET, "name", name);
            f.put(this, CHARSET, "aliases", list.get());
            f.ret_void()
        }),
        // The names of the characters of Unicode are read from a file of
        // the JDK (`\N{name}` in a regular expression).
        ("java/lang/Character", "codePointOf" | "getName", _) => {
            Native(|f| f.unsupported("the names of the characters of Unicode (java.lang.CharacterName)"))
        }
        // So are the tables of the normalization of Unicode, which a
        // regular expression reaches with `Pattern.CANON_EQ`.
        _ if class.starts_with("jdk/internal/icu/") => Native(|f| {
            f.unsupported("the normalization of Unicode (jdk.internal.icu: Pattern.CANON_EQ, java.text.Normalizer)")
        }),
        ("java/util/Formatter$FormatSpecifier", "printDateTime", _) => {
            Native(|f| f.unsupported("dates and times in a format (%t, java.util.Formatter)"))
        }
        // Classes whose state the virtual machine of the JDK keeps, not
        // their bytecode.
        _ if class == "java/lang/Thread"
            || class.starts_with("java/lang/Thread$")
            || class == "java/lang/ThreadLocal" =>
        {
            Cut("threads (java.lang.Thread): a program has one")
        }
        _ if class.starts_with("java/lang/reflect/") || class.starts_with("java/lang/invoke/") => {
            Cut("reflection (java.lang.reflect, java.lang.invoke)")
        }
        _ if class.starts_with("java/lang/ref/") => Cut(
            "references the collector knows of (java.lang.ref): there are no weak references, cleaners or finalizers",
        ),
        ("jdk/internal/util/Preconditions", _, _) if desc.contains(BI_FUNCTION) => {
            Cut("only the checks of int indices of jdk.internal.util.Preconditions are supported")
        }
        _ => return None,
    })
}

/// `ArraysSupport.mismatch(a, b, length)` and `mismatch(a, aFrom, b,
/// bFrom, length)` for the arrays of each primitive type: the index of
/// the first pair of elements that differ, -1 if none does. Two floats
/// differ when their bits do, unless both are NaN.
fn mismatch(f: &Fb) {
    let desc = f.method.1.clone();
    let kind = desc.as_bytes()[2];
    let zero = f.i32(0);
    let (a, a_from, b, b_from, length) = match desc.len() {
        8 => (f.param(0), zero, f.param(1), zero, f.param(2)),
        _ => (f.param(0), f.param(1), f.param(2), f.param(3), f.param(4)),
    };
    let (ty, size) = match kind {
        b'Z' | b'B' => (I8, 1),
        b'C' | b'S' => (I16, 2),
        b'I' | b'F' => (I32, 4),
        _ => (I64, 8),
    };
    let i = f.var(I32);
    f.while_(
        || i.get().slt(length),
        || {
            let x = f.data(a).index(a_from + i.get(), size).load(ty, 0);
            let y = f.data(b).index(b_from + i.get(), size).load(ty, 0);
            let differ = match kind {
                b'F' => x.ne(y) & ((x & 0x7fff_ffff).ugt(0x7f80_0000) & (y & 0x7fff_ffff).ugt(0x7f80_0000)).not(),
                b'D' => {
                    let nan = 0x7ff0_0000_0000_0000;
                    x.ne(y) & ((x & i64::MAX).ugt(nan) & (y & i64::MAX).ugt(nan)).not()
                }
                _ => x.ne(y),
            };
            f.if_(differ, || f.ret(i.get()));
            i.add(1);
        },
    );
    f.ret(f.i32(-1))
}

/// The classes of the library that are `Comparable` to themselves.
const SELF_COMPARABLE: [&str; 9] = [
    "java/lang/String",
    "java/lang/Integer",
    "java/lang/Long",
    "java/lang/Short",
    "java/lang/Byte",
    "java/lang/Character",
    "java/lang/Boolean",
    "java/lang/Double",
    "java/lang/Float",
];

/// Ends the program if the parameter `n`, a formatter of exceptions, is
/// not null: a null one stands for `IndexOutOfBoundsException`.
fn default_formatter(f: &Fb, n: usize) {
    f.if_(f.param(n).ne(0), || {
        f.unsupported("a check of indices of jdk.internal.util.Preconditions with its own exception")
    });
}

/// Returns a new array of the class `class` and of `length` elements,
/// with those of the array in the first parameter from `from` on, as far
/// as both go.
fn copy_of_range<'a>(f: &'a Fb<'a>, from: V<'a>, length: V<'a>, class: V<'a>) {
    let original = f.param(0);
    f.null_check(original);
    f.null_check(class);
    let copy = f.h("new_array", &[class, length]);
    let rest = f.len(original) - from;
    let count = f.select(rest.slt(length), rest, length);
    f.scall(
        "java/lang/System",
        "arraycopy",
        "(Ljava/lang/Object;ILjava/lang/Object;II)V",
        &[original, from, copy, f.i32(0), count],
    );
    f.ret(copy)
}

const INDEX: &str = "java/lang/IndexOutOfBoundsException";

/// Throws an `IndexOutOfBoundsException` whose message is made of texts
/// and numbers in turn.
fn out_of_bounds<'a>(f: &'a Fb<'a>, parts: &[(&str, V<'a>)], end: &str) {
    let sb = f.h("sb_new", &[]);
    for (text, number) in parts {
        f.h("sb_str", &[sb, f.lit(text)]);
        f.h("sb_long", &[sb, number.long()]);
    }
    f.h("sb_str", &[sb, f.lit(end)]);
    f.throw_new(INDEX, f.h("sb_string", &[sb]));
}

/// `Objects.checkIndex(index, length)`.
pub(crate) fn check_index(f: &Fb) {
    let (index, length) = (f.param(0), f.param(1));
    f.if_(index.uge(length) | length.slt(0), || {
        out_of_bounds(f, &[("Index ", index), (" out of bounds for length ", length)], "")
    });
    f.ret(index)
}

/// `Objects.checkFromToIndex(from, to, length)`.
pub(crate) fn check_from_to(f: &Fb) {
    let (from, to, length) = (f.param(0), f.param(1), f.param(2));
    f.if_(from.slt(0) | from.sgt(to) | to.sgt(length), || {
        out_of_bounds(f, &[("Range [", from), (", ", to), (") out of bounds for length ", length)], "")
    });
    f.ret(from)
}

/// `Objects.checkFromIndexSize(from, size, length)`.
pub(crate) fn check_from_size(f: &Fb) {
    let (from, size, length) = (f.param(0), f.param(1), f.param(2));
    f.if_((length | from | size).slt(0) | size.sgt(length - from), || {
        let parts = [("Range [", from), (", ", from), (" + ", size), (") out of bounds for length ", length)];
        out_of_bounds(f, &parts, "")
    });
    f.ret(from)
}
