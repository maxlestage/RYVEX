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
use crate::world::{Gen, REFERENCE, REFERENT};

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
const FORK_JOIN_POOL: &str = "java/util/concurrent/ForkJoinPool";
const AUTO_SHUTDOWN: &str = "java/util/concurrent/Executors$AutoShutdownDelegatedExecutorService";
const DELEGATED: &str = "java/util/concurrent/Executors$DelegatedExecutorService";
const UNSAFE: &str = "jdk/internal/misc/Unsafe";
const THREAD: &str = "java/lang/Thread";
const TLR: &str = "java/util/concurrent/ThreadLocalRandom";
const THREAD_LOCAL: &str = "java/lang/ThreadLocal";
const QUEUE: &str = "java/lang/ref/ReferenceQueue";
const SECURE_RANDOM: &str = "the random numbers of the system (java.security.SecureRandom)";

/// The static fields of the JDK that have their value here, without the
/// initializer of their class: where the elements of an array start and
/// how far apart they are, which `jdk.internal.misc.Unsafe` asks of the
/// virtual machine: those of the layout of arrays here, which the
/// accesses of `Unsafe` to the elements of arrays (see `atomics`) take.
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

/// The instance fields a class of the JDK is given beside its own, for
/// what is put in the place of its methods: a `ThreadLocal` holds its
/// value when there is one thread (see [`method`]); with threads, a
/// `Thread` holds its block (see `threads`) and the values of the
/// `ThreadLocal`s, keys and values in turn.
pub(crate) fn extra_fields(class: &str, threads: bool) -> &'static [(&'static str, &'static str)] {
    match class {
        THREAD_LOCAL => &[("$value", "Ljava/lang/Object;"), ("$present", "Z")],
        THREAD if threads => &[("$native", "J"), ("$locals", "[Ljava/lang/Object;")],
        _ => &[],
    }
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
        // The values of `ThreadLocal`s of the carrier of a virtual thread,
        // which is the thread itself here.
        (
            "jdk/internal/access/JavaLangAccess",
            "getCarrierThreadLocal"
            | "setCarrierThreadLocal"
            | "removeCarrierThreadLocal"
            | "isCarrierThreadLocalPresent",
            _,
        ) => Some((
            "java/lang/ThreadLocal",
            match name {
                "getCarrierThreadLocal" => "getCarrierThreadLocal",
                "setCarrierThreadLocal" => "setCarrierThreadLocal",
                "removeCarrierThreadLocal" => "removeCarrierThreadLocal",
                _ => "isCarrierThreadLocalPresent",
            },
        )),
        ("jdk/internal/access/JavaLangAccess", "currentCarrierThread", "()Ljava/lang/Thread;") => {
            Some(("java/lang/Thread", "currentCarrierThread"))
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
        // The probe of the thread, by which `LongAdder` (JDK 25) spreads
        // the threads that contend over cells.
        ("jdk/internal/access/JavaUtilConcurrentTLRAccess", _, _) => match name {
            "getThreadLocalRandomProbe" => Some((TLR, "getProbe")),
            "advanceThreadLocalRandomProbe" => Some((TLR, "advanceProbe")),
            "nextSecondaryThreadLocalRandomSeed" => Some((TLR, "nextSecondarySeed")),
            _ => None,
        },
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
///   ([`static_int`]); `getUnsafe` gives a constant object, whose
///   accesses to objects and arrays are substituted and whose other
///   methods are cut.
const NO_INITIALIZER: &[&str] = &["jdk/internal/util/ArraysSupport", "jdk/internal/misc/Unsafe"];

pub(crate) fn no_initializer(class: &str) -> bool {
    NO_INITIALIZER.contains(&class)
}

/// The classes of the JDK no object of which is made, and why: where the
/// bytecode makes one, the program ends with the reason.
///
/// - In a program of one thread (`threads` false), the tasks of
///   `DualPivotQuicksort`: `Arrays.sort` sorts in the calling thread and
///   never makes one; `Arrays.parallelSort` does, and starts threads.
/// - There too, every task of `java.util.concurrent` (`ForkJoinTask`)
///   but those of `BigInteger`, which runs them in the calling thread
///   unless it multiplies in parallel: a sequential stream makes none, a
///   parallel one does. With threads, they run in the pools of
///   `ForkJoinPool`.
/// - `java.text.DecimalFormat`: a format makes one for a locale other
///   than `Locale.US`, from the locale data of the JDK.
/// - `java.security.SecureRandom`: the random numbers of the system,
///   which `ThreadLocalRandom` reaches without using (see
///   [`ZERO_INITIALIZER`]).
pub(crate) fn no_instances(class: &crate::world::ClassInfo, threads: bool) -> Option<&'static str> {
    match class.name.as_str() {
        "java/util/DualPivotQuicksort$Sorter"
        | "java/util/DualPivotQuicksort$Merger"
        | "java/util/DualPivotQuicksort$RunMerger"
            if !threads =>
        {
            Some("sorting in several threads (Arrays.parallelSort) in a program of one thread")
        }
        // Run in the calling thread (see `RecursiveOp.forkOrInvoke`).
        "java/math/BigInteger$RecursiveOp$RecursiveMultiply" | "java/math/BigInteger$RecursiveOp$RecursiveSquare" => {
            None
        }
        "java/security/SecureRandom" => Some(SECURE_RANDOM),
        "java/text/DecimalFormat" => {
            Some("the locale data of the JDK (java.text): a format in a locale other than Locale.US")
        }
        _ if !threads && class.supers.iter().any(|s| s.name == FORK_JOIN_TASK) => Some(
            "the tasks of java.util.concurrent (ForkJoinTask), which run in several threads, in a program of one thread",
        ),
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
/// - `java.math.BigInteger$RecursiveOp`, in a program of one thread: the
///   depth down to which a product is split between threads, from the
///   number of processors, which only `parallelMultiply` reads, and it
///   starts threads. Its superclass, a task of `java.util.concurrent`
///   whose initializer asks `Unsafe`, is not initialized either: the
///   tasks run in the calling thread (see `forkOrInvoke` in
///   `one_thread`).
///
/// - `java.lang.invoke.VarHandle`: what its initializer sets serves the
///   handles of the JDK, which are not used here (see `atomics`); its
///   static methods that are reached are the fences, which do nothing.
///
/// - `java.security.SecureRandom`, whose initializer reads the
///   properties of the security of the JDK: none of its objects is made
///   (see [`no_instances`]), and its static method `getSeed` ends the
///   program; `ThreadLocalRandom` calls it only when a property that is
///   not set asks for it.
///
/// - `java.lang.ClassLoader`, which the constructor of `Thread` names for
///   the class loader of the system, never asked for (there are no class
///   loaders; [`with_threads`]).
///
/// - `jdk.internal.vm.ThreadContainers`, which keeps the containers of
///   threads in weak references, and `SharedThreadContainer`, which
///   reaches into `java.lang`: containers only start threads here (see
///   [`with_threads`]).
///
/// - `Thread$ThreadIdentifiers` and `Thread$ThreadNumbering`: the counters
///   of the identifiers and the names of new threads, which ask `Unsafe`
///   for the place of their static field: their `next` is put in its
///   place (see [`with_threads`]).
///
/// - `sun.security.util.SecurityConstants`, whose permissions the
///   constructor of `Thread` of JDK 21 names when there is a security
///   manager, of which there is none (`System.getSecurityManager`).
///
/// - `java.lang.ref.Reference`, whose initializer starts the thread that
///   gives the references the collector clears to their queues: here the
///   program does that itself (see `gc` and [`method`]), and the methods
///   that would wait for that thread are not reached.
///
/// - `java.util.Tripwire` and `java.util.stream.Tripwire`: `ENABLED`,
///   from the property `org.openjdk.java.util.stream.tripwire`; their
///   `trip`, which reports through a logger, is then never called.
const ZERO_INITIALIZER: &[&str] = &[
    "java/lang/ClassLoader",
    "java/lang/ref/Reference",
    "java/lang/Thread$ThreadIdentifiers",
    "java/lang/Thread$ThreadNumbering",
    "jdk/internal/vm/SharedThreadContainer",
    "jdk/internal/vm/ThreadContainers",
    "java/lang/invoke/VarHandle",
    "java/security/SecureRandom",
    "java/util/Arrays$LegacyMergeSort",
    "java/math/BigInteger$RecursiveOp",
    "java/util/Tripwire",
    "java/util/stream/Tripwire",
    "sun/security/util/SecurityConstants",
];

/// Whether nothing is run before the first use of the class `class` of
/// the JDK: not its initializer, and not those of its superclasses.
pub(crate) fn zero_initializer(class: &str, threads: bool) -> bool {
    ZERO_INITIALIZER.contains(&class) && !(threads && class == "java/math/BigInteger$RecursiveOp")
}

/// What stands for the method `name` `desc` of the class `class` of the
/// JDK, if not its bytecode; `threads` when the program starts threads.
pub(crate) fn method(class: &str, name: &str, desc: &str, threads: bool) -> Option<Subst> {
    if let Some(subst) = if threads { with_threads(class, name, desc) } else { one_thread(class, name, desc) } {
        return subst;
    }
    Some(match (class, name, desc) {
        (_, "<clinit>", _) if zero_initializer(class, threads) => Native(|f| f.ret_void()),
        (_, "<clinit>", _) if no_initializer(class) => Native(|f| f.ret_void()),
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
            "getJavaLangAccess" | "getJavaUtilCollectionAccess" | "getJavaUtilConcurrentTLRAccess",
            "()Ljdk/internal/access/JavaLangAccess;"
            | "()Ljdk/internal/access/JavaUtilCollectionAccess;"
            | "()Ljdk/internal/access/JavaUtilConcurrentTLRAccess;",
        ) => Native(|f| f.ret(f.null())),
        // What `ForkJoinPool` gives the JDK to reach into it, which
        // nothing here asks for.
        ("jdk/internal/access/SharedSecrets", "setJavaUtilConcurrentFJPAccess", _) => Native(|f| f.ret_void()),
        ("jdk/internal/access/SharedSecrets", _, _) => {
            Cut("the access to the inside of java.lang of the JDK (jdk.internal.access.SharedSecrets)")
        }
        // The access to memory behind atomics, `java.util.Random`,
        // `ConcurrentHashMap` and `ThreadLocal` (see `atomics`): the
        // object of `Unsafe` is a constant; the loads, stores and atomic
        // operations on an object and an offset are those of one thread,
        // or of the machine with threads;
        // the arrays are laid out as here.
        ("jdk/internal/misc/Unsafe", "getUnsafe", "()Ljdk/internal/misc/Unsafe;") => {
            Native(|f| match f.w.constant_object("jvm.unsafe", UNSAFE) {
                Ok(object) => f.ret(f.addr(object)),
                Err(e) => {
                    f.w.fail(e);
                    f.ret(f.null())
                }
            })
        }
        (UNSAFE, _, _) if crate::atomics::unsafe_access(name, desc).is_some() => Native(crate::atomics::unsafe_body),
        (UNSAFE, "arrayBaseOffset", "(Ljava/lang/Class;)I" | "(Ljava/lang/Class;)J") => Native(|f| {
            f.null_check(f.param(1));
            f.ret(f.iconst(f.ret.unwrap_or(I32), crate::world::ARRAY_DATA as i64))
        }),
        (UNSAFE, "arrayIndexScale", "(Ljava/lang/Class;)I") => Native(|f| {
            let class = f.param(1);
            f.null_check(class);
            f.if_((class.load(I32, crate::world::CLASS_FLAGS) & crate::world::FLAG_ARRAY).eq(0), || {
                f.throw_new("java/lang/IllegalArgumentException", f.null())
            });
            f.ret(class.load(I32, crate::world::CLASS_SIZE))
        }),
        (UNSAFE, "fullFence" | "loadFence" | "storeFence" | "storeStoreFence" | "loadLoadFence", "()V") => {
            Native(|f| f.ret_void())
        }
        (UNSAFE, "throwException", "(Ljava/lang/Throwable;)V") => Native(|f| {
            f.null_check(f.param(1));
            f.throw(f.param(1))
        }),
        // Waiting for another thread, which the locks of
        // `java.util.concurrent` do only when one holds them.
        (UNSAFE, "park", "(ZJ)V") => {
            Native(|f| f.unsupported("waiting for another thread (LockSupport.park): a program has one thread"))
        }
        (UNSAFE, "unpark", "(Ljava/lang/Object;)V") => Native(|f| f.ret_void()),
        ("java/util/concurrent/locks/LockSupport", _, _) if name.starts_with("park") => {
            Native(|f| f.unsupported("waiting for another thread (LockSupport.park): a program has one thread"))
        }
        ("java/util/concurrent/locks/LockSupport", "unpark", "(Ljava/lang/Thread;)V") => Native(|f| f.ret_void()),
        _ if class == "jdk/internal/misc/VirtualThreads" || class.starts_with("java/lang/VirtualThread") => {
            Native(|f| f.unsupported("virtual threads"))
        }
        // The frames of the stack, of which nothing is kept.
        ("java/lang/StackWalker", "walk" | "forEach" | "getCallerClass", _) => {
            Native(|f| f.unsupported("the frames of the stack (java.lang.StackWalker)"))
        }
        (
            "java/lang/invoke/VarHandle",
            "fullFence" | "acquireFence" | "releaseFence" | "loadLoadFence" | "storeStoreFence",
            "()V",
        ) => Native(|f| f.ret_void()),
        // Whether `compareAndSet` of a `long` is one instruction of the
        // machine: it is one store here.
        ("java/util/concurrent/atomic/AtomicLong", "VMSupportsCS8", "()Z") => Native(|f| f.ret(f.i32(1))),
        // What the virtual machine tells the JDK when it starts: the JDK
        // has booted (`initLevel` 4, `SYSTEM_BOOTED`) when `main` runs.
        ("jdk/internal/misc/VM", "initialize", "()V") => Native(|f| {
            f.static_field("jdk/internal/misc/VM", "initLevel").store(0, f.i32(4));
            f.ret_void()
        }),
        // The system properties the JDK reads for itself, as `java` has
        // them when it is started without options: none of those it asks
        // for (`java.util.secureRandomSeed`) is set.
        ("jdk/internal/misc/VM", "getSavedProperty", "(Ljava/lang/String;)Ljava/lang/String;") => {
            Native(|f| f.ret(f.null()))
        }
        // The charset of the text of `java` (`file.encoding`), UTF-8 since
        // Java 18.
        ("java/nio/charset/Charset", "defaultCharset", "()Ljava/nio/charset/Charset;") => {
            Native(|f| f.ret(f.get_static("java/nio/charset/StandardCharsets", "UTF_8", Ptr)))
        }
        // The charsets of `StandardCharsets`, by name: the JDK looks for
        // the others with reflection, and they are refused.
        ("java/nio/charset/Charset", "forName", "(Ljava/lang/String;)Ljava/nio/charset/Charset;") => {
            Native(crate::library::charset_for_name)
        }
        // The seeds of the system, which `ThreadLocalRandom` asks for only
        // when such a property is set.
        ("java/security/SecureRandom", "getSeed", "(I)[B") => Native(|f| f.unsupported(SECURE_RANDOM)),
        // What a privileged action of the JDK runs, which asks whose code
        // calls it: there is no security manager.
        ("java/security/AccessController", "doPrivileged", "(Ljava/security/PrivilegedAction;)Ljava/lang/Object;") => {
            Native(|f| {
                let action = f.param(0);
                f.null_check(action);
                f.ret(f.icall("java/security/PrivilegedAction", "run", "()Ljava/lang/Object;", &[action]))
            })
        }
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
        (UNSAFE, _, _) => Cut(
            "the memory outside the heap and the classes of jdk.internal.misc.Unsafe: only the access to the fields \
             of objects and the elements of arrays is supported",
        ),
        // Areas that end in one of the two above, or in the locale data and
        // the reflection of the JDK, named here for a message that says so.
        // The symbols of numbers in formats (`java.util.Formatter`): the
        // separators the locales of the class library keep (`Locale.US`
        // without one), and the digits and the minus sign all of them
        // share.
        ("java/util/Formatter", "getZero", LOCALE_CHAR) => Native(|f| f.ret(f.i32('0' as i64))),
        ("java/util/Formatter", "getDecimalSeparator", LOCALE_CHAR) => Native(|f| separator(f, "decimal", '.')),
        ("java/util/Formatter", "getGroupingSeparator", LOCALE_CHAR) => Native(|f| separator(f, "grouping", ',')),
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
        // A `ThreadLocal` of a program of one thread (with threads, see
        // `with_threads`): its value is a field
        // of its own (see [`extra_fields`]), not an entry of a map of the
        // thread whose keys are weak references. Those of the carrier of
        // a virtual thread are those of the thread itself.
        (THREAD_LOCAL, "get" | "getCarrierThreadLocal", "()Ljava/lang/Object;") => Native(|f| {
            let this = f.param(0);
            f.if_(f.get(this, THREAD_LOCAL, "$present").ne(0), || f.ret(f.get(this, THREAD_LOCAL, "$value")));
            let value = f.vcall(THREAD_LOCAL, "initialValue", "()Ljava/lang/Object;", &[this]);
            f.put(this, THREAD_LOCAL, "$value", value);
            f.put(this, THREAD_LOCAL, "$present", f.i8(1));
            f.ret(value)
        }),
        (THREAD_LOCAL, "set" | "setCarrierThreadLocal", "(Ljava/lang/Object;)V") => Native(|f| {
            f.put(f.param(0), THREAD_LOCAL, "$value", f.param(1));
            f.put(f.param(0), THREAD_LOCAL, "$present", f.i8(1));
            f.ret_void()
        }),
        (THREAD_LOCAL, "remove" | "removeCarrierThreadLocal", "()V") => Native(|f| {
            f.put(f.param(0), THREAD_LOCAL, "$value", f.null());
            f.put(f.param(0), THREAD_LOCAL, "$present", f.i8(0));
            f.ret_void()
        }),
        (THREAD_LOCAL, "isPresent" | "isCarrierThreadLocalPresent", "()Z") => {
            Native(|f| f.ret(f.get(f.param(0), THREAD_LOCAL, "$present").zext(I32)))
        }
        // The one thread of a program that starts none, the main one,
        // which the virtual machine makes before `main` runs.
        (THREAD, "currentThread" | "currentCarrierThread", "()Ljava/lang/Thread;") => Native(main_thread),
        (THREAD, "getThreads", "()[Ljava/lang/Thread;") => Native(|f| {
            let threads = f.h("array", &[f.class_ptr("[Ljava/lang/Thread;"), f.i32(1)]);
            let main = f.scall(THREAD, "currentThread", "()Ljava/lang/Thread;", &[]);
            f.data(threads).store(0, main);
            f.ret(threads)
        }),
        (THREAD, "registerNatives", "()V") => Native(|f| f.ret_void()),
        // Its task: the JDK runs it with the bindings of scoped values,
        // which are not supported.
        (THREAD, "run", "()V") => Native(|f| {
            let holder = f.get(f.param(0), THREAD, "holder");
            let task = f.get(holder, "java/lang/Thread$FieldHolder", "task");
            f.if_(task.ne(0), || {
                f.icall("java/lang/Runnable", "run", "()V", &[task]);
            });
            f.ret_void()
        }),
        (THREAD, "yield" | "onSpinWait" | "yield0" | "clearInterruptEvent", "()V") => Native(|f| f.ret_void()),
        // What the virtual machine keeps of a thread besides its fields:
        // its interruption, its priority and its name, which the fields
        // tell.
        (THREAD, "interrupt0", "()V")
        | (THREAD, "setPriority0", "(I)V")
        | (THREAD, "setNativeName", "(Ljava/lang/String;)V") => Native(|f| f.ret_void()),
        (THREAD, "holdsLock", _) => Native(|f| f.unsupported("the monitors a thread holds (Thread.holdsLock)")),
        (THREAD, "getStackTrace0" | "dumpThreads", _) => {
            Native(|f| f.unsupported("the stack of a thread (Thread.getStackTrace)"))
        }
        // What only a virtual thread reaches, of which there are none.
        (THREAD, "virtualThreadGroup", _) => Native(|f| f.unsupported("virtual threads")),
        _ if class.starts_with("java/lang/reflect/") || class.starts_with("java/lang/invoke/") => {
            Cut("reflection (java.lang.reflect, java.lang.invoke)")
        }
        // What keeps an object reachable until then, for its cleaners and
        // finalizers: there are none.
        (REFERENCE, "reachabilityFence", "(Ljava/lang/Object;)V") => Native(|f| f.ret_void()),
        // The referent of a reference, which the collector clears (see
        // `gc`): what the virtual machine does for these.
        (REFERENCE, "get0", "()Ljava/lang/Object;") => Native(|f| f.ret(f.get(f.param(0), REFERENCE, REFERENT))),
        (REFERENCE | "java/lang/ref/PhantomReference", "refersTo0", "(Ljava/lang/Object;)Z") => {
            Native(|f| f.ret(f.get(f.param(0), REFERENCE, REFERENT).eq(f.param(1)).zext(I32)))
        }
        (REFERENCE | "java/lang/ref/PhantomReference", "clear0", "()V") => Native(|f| {
            f.put(f.param(0), REFERENCE, REFERENT, f.null());
            f.ret_void()
        }),
        // A queue first takes the references the collector cleared, which
        // no thread of the JDK hands over here.
        (QUEUE, "poll", "()Ljava/lang/ref/Reference;") => Native(poll_queue),
        (QUEUE, "remove", "(J)Ljava/lang/ref/Reference;") => Native(|f| remove_from_queue(f, f.param(1))),
        (QUEUE, "remove", "()Ljava/lang/ref/Reference;") => Native(|f| remove_from_queue(f, f.i64(0))),
        _ if class.starts_with("java/lang/ref/Cleaner")
            || class.starts_with("jdk/internal/ref/")
            || class.starts_with("java/lang/ref/Final") =>
        {
            Cut("cleaners and finalizers (java.lang.ref.Cleaner): there is no thread that runs them")
        }
        ("jdk/internal/util/Preconditions", _, _) if desc.contains(BI_FUNCTION) => {
            Cut("only the checks of int indices of jdk.internal.util.Preconditions are supported")
        }
        _ => return None,
    })
}

/// What a program for one thread has in the place of what starts a thread
/// or waits for one: the program is translated again for several when it
/// reaches it (see `threads`). `Some(None)` for the bytecode.
///
/// The pools of `java.util.concurrent` (`ForkJoinPool`) and the tasks
/// that go to them (`ForkJoinTask.fork`) start threads too, and so does
/// a stream made parallel (`parallel()`, `parallelStream()`). A
/// sequential stream reaches the evaluation in parallel of its operations
/// through a table without calling it: it ends the program here, which
/// only a parallel stream would reach.
fn one_thread(class: &str, name: &str, desc: &str) -> Option<Option<Subst>> {
    let wants: Gen = |f| {
        f.w.wants_threads.set(true);
        f.trap()
    };
    Some(match (class, name, desc) {
        (THREAD, "<init>" | "start" | "start0" | "sleep" | "sleepNanos" | "sleep0" | "sleepNanos0" | "join", _)
        | ("java/lang/Object", "wait" | "notify" | "notifyAll", _)
        | (FORK_JOIN_POOL, _, _)
        | (FORK_JOIN_TASK, "fork", "()Ljava/util/concurrent/ForkJoinTask;")
        | ("java/util/stream/AbstractPipeline", "parallel", "()Ljava/util/stream/BaseStream;")
        | ("java/util/Collection", "parallelStream", "()Ljava/util/stream/Stream;")
        | ("java/math/BigInteger", "parallelMultiply", _) => Some(Native(wants)),
        // A queue of references, which nothing waits on here.
        (QUEUE, "enqueue0", "(Ljava/lang/ref/Reference;)Z") => Some(Native(enqueue_alone)),
        // The products and squares of large numbers in `BigInteger` are
        // tasks of `java.util.concurrent`, run in the calling thread unless
        // `parallelMultiply` asks for several: `invoke` runs one there, and
        // `join` gives its result; there is nothing else to wait for.
        ("java/math/BigInteger$RecursiveOp", "forkOrInvoke", "()Ljava/util/concurrent/RecursiveTask;") => {
            Some(Native(|f| {
                let this = f.param(0);
                f.if_(f.get(this, "java/math/BigInteger$RecursiveOp", "parallel").ne(0), || {
                    f.unsupported("multiplying in several threads (BigInteger.parallelMultiply)")
                });
                f.scall(FORK_JOIN_TASK, "invoke", "()Ljava/lang/Object;", &[this]);
                f.ret(this)
            }))
        }
        (FORK_JOIN_TASK, "invoke", "()Ljava/lang/Object;") => Some(Native(|f| {
            let this = f.param(0);
            f.vcall(FORK_JOIN_TASK, "exec", "()Z", &[this]);
            f.put(this, FORK_JOIN_TASK, "status", f.i32(i32::MIN as i64));
            f.ret(f.vcall(FORK_JOIN_TASK, "getRawResult", "()Ljava/lang/Object;", &[this]))
        })),
        (FORK_JOIN_TASK, "join", "()Ljava/lang/Object;") => Some(Native(|f| {
            let this = f.param(0);
            f.if_(f.get(this, FORK_JOIN_TASK, "status").sge(0), || {
                f.unsupported("waiting for a task of java.util.concurrent that has not run (ForkJoinTask.join)")
            });
            f.ret(f.vcall(FORK_JOIN_TASK, "getRawResult", "()Ljava/lang/Object;", &[this]))
        })),
        // What waits for a task that another thread runs: the tasks of
        // `BigInteger` reach it through a table (`get`, as `Supplier.get`).
        (FORK_JOIN_TASK, "awaitDone" | "get", _) => {
            Some(Native(|f| f.unsupported("waiting for a task of java.util.concurrent (ForkJoinTask)")))
        }
        _ if class.starts_with("java/util/stream/")
            && matches!(name, "opEvaluateParallel" | "opEvaluateParallelLazy" | "evaluateParallel") =>
        {
            Some(Native(|f| f.unsupported("parallel streams (java.util.stream) in a program of one thread")))
        }
        _ => return None,
    })
}

/// What a program with threads has in the place of the bytecode of the
/// JDK, where it differs from one thread (see `threads`). `Some(None)` for
/// the bytecode.
fn with_threads(class: &str, name: &str, desc: &str) -> Option<Option<Subst>> {
    const LOCK_SUPPORT: &str = "java/util/concurrent/locks/LockSupport";
    Some(Some(match (class, name, desc) {
        (THREAD, "<init>" | "start" | "join" | "sleep", _) if desc != "(Ljdk/internal/vm/ThreadContainer;)V" => {
            return Some(None);
        }
        // A thread started in a container of threads: the containers of
        // the JDK only count and list their threads.
        (THREAD, "start", _) => Native(|f| {
            f.scall(THREAD, "start", "()V", &[f.param(0)]);
            f.ret_void()
        }),
        (
            "jdk/internal/vm/ThreadContainer" | "jdk/internal/vm/SharedThreadContainer",
            "start",
            "(Ljava/lang/Thread;)V",
        ) => Native(|f| {
            f.null_check(f.param(1));
            f.scall(THREAD, "start", "()V", &[f.param(1)]);
            f.ret_void()
        }),
        // The container of the threads of a pool (`ThreadPoolExecutor`):
        // an object that keeps its name, made without its constructor,
        // whose initializer, which reaches into `java.lang`, is not run.
        ("jdk/internal/vm/SharedThreadContainer", "create", _) => Native(|f| {
            const SHARED: &str = "jdk/internal/vm/SharedThreadContainer";
            if let Ok(c) = f.w.class(SHARED) {
                f.w.instantiate(&c);
            }
            let container = f.h("new", &[f.class_ptr(SHARED)]);
            let name = f.param(f.method.1.matches(';').count() - 2);
            f.put(container, SHARED, "name", name);
            f.ret(container)
        }),
        ("jdk/internal/vm/SharedThreadContainer", "onStart" | "onExit" | "close", _) => Native(|f| f.ret_void()),
        ("jdk/internal/vm/SharedThreadContainer", "threads", _) => {
            Native(|f| f.unsupported("the threads of a container (jdk.internal.vm.SharedThreadContainer)"))
        }
        ("jdk/internal/vm/ThreadContainers", "registerContainer", _) => Native(|f| f.ret(f.null())),
        ("jdk/internal/vm/ThreadContainers", "deregisterContainer", _) => Native(|f| f.ret_void()),
        ("jdk/internal/vm/ThreadContainers", "root", _) => {
            Native(|f| f.unsupported("the root container of threads (jdk.internal.vm.ThreadContainers)"))
        }
        (THREAD, "start0", "()V") => Native(|f| {
            const HOLDER: &str = "java/lang/Thread$FieldHolder";
            let this = f.param(0);
            let holder = f.get(this, THREAD, "holder");
            // Alive and runnable (`JVMTI_THREAD_STATE_ALIVE | RUNNABLE`).
            let (status, _) = f.field_at(HOLDER, "threadStatus");
            crate::threads::store(f, 4, holder.offset(status as i64), f.i64(5));
            let (eetop, _) = f.field_at(THREAD, "eetop");
            crate::threads::store(f, 8, this.offset(eetop as i64), f.i64(1));
            f.h("thread.start", &[this]);
            f.ret_void()
        }),
        (THREAD, "currentThread" | "currentCarrierThread", "()Ljava/lang/Thread;") => {
            Native(|f| f.ret(f.h("thread.current", &[])))
        }
        (THREAD, "sleepNanos" | "sleepNanos0" | "sleep0", "(J)V") => Native(|f| {
            f.h("thread.sleep", &[f.param(0)]);
            f.ret_void()
        }),
        (THREAD, "yield0", "()V") => Native(|f| {
            crate::threads::yield_now(f);
            f.ret_void()
        }),
        (THREAD, "interrupt0", "()V") => Native(|f| {
            f.h("thread.interrupt", &[f.param(0)]);
            f.ret_void()
        }),
        (THREAD, "holdsLock", "(Ljava/lang/Object;)Z") => Native(|f| {
            f.null_check(f.param(0));
            f.ret(f.h("monitor.holds", &[f.param(0)]))
        }),
        (THREAD, "getThreads", _) => Native(|f| f.unsupported("the list of the threads (Thread.getAllStackTraces)")),
        // The context of access control a new thread of JDK 21 inherits,
        // which only a security manager reads: none.
        ("java/security/AccessController", "getContext", "()Ljava/security/AccessControlContext;") => {
            Native(|f| f.ret(f.null()))
        }
        // Whether a subclass of `Thread` overrides the methods of its class
        // loader, which JDK 21 asks under a security manager only: there
        // is none.
        (THREAD, "isCCLOverridden", "(Ljava/lang/Class;)Z") => Native(|f| f.ret(f.i32(0))),
        // There are no class loaders: a thread has none for its context
        // unless the program sets one.
        (THREAD, "getContextClassLoader", "()Ljava/lang/ClassLoader;") => {
            Native(|f| f.ret(f.get(f.param(0), THREAD, "contextClassLoader")))
        }
        ("java/lang/ClassLoader", "getSystemClassLoader", _) => {
            Native(|f| f.unsupported("class loaders (ClassLoader.getSystemClassLoader)"))
        }
        ("java/lang/Thread$ThreadIdentifiers", "next", "()J") => Native(crate::threads::next_id),
        ("java/lang/Thread$ThreadNumbering", "next", "()I") => Native(crate::threads::next_number),
        // Waiting, through `Unsafe`.
        (UNSAFE, "park", "(ZJ)V") => Native(|f| {
            f.h("thread.park", &[f.param(1).zext(I32), f.param(2)]);
            f.ret_void()
        }),
        (UNSAFE, "unpark", "(Ljava/lang/Object;)V") => Native(|f| {
            f.if_(f.param(1).ne(0), || {
                f.h("thread.unpark", &[f.param(1)]);
            });
            f.ret_void()
        }),
        (LOCK_SUPPORT, "park", "()V" | "(Ljava/lang/Object;)V") => Native(|f| {
            f.h("thread.park", &[f.i32(0), f.i64(0)]);
            f.ret_void()
        }),
        (LOCK_SUPPORT, "parkNanos", "(J)V" | "(Ljava/lang/Object;J)V") => Native(|f| {
            let nanos = f.param(f.method.1.matches(';').count());
            f.if_(nanos.sgt(0), || {
                f.h("thread.park", &[f.i32(0), nanos]);
            });
            f.ret_void()
        }),
        (LOCK_SUPPORT, "parkUntil", "(J)V" | "(Ljava/lang/Object;J)V") => Native(|f| {
            let deadline = f.param(f.method.1.matches(';').count());
            f.h("thread.park", &[f.i32(1), deadline]);
            f.ret_void()
        }),
        (LOCK_SUPPORT, "unpark", "(Ljava/lang/Thread;)V") => Native(|f| {
            f.if_(f.param(0).ne(0), || {
                f.h("thread.unpark", &[f.param(0)]);
            });
            f.ret_void()
        }),
        // The executors of one thread (`Executors.newSingleThreadExecutor`)
        // shut themselves down when they can no longer be reached, by a
        // cleaner of `java.lang.ref`, which there is none of here: the
        // program shuts them down.
        (AUTO_SHUTDOWN, "<init>", "(Ljava/util/concurrent/ExecutorService;)V") => Native(|f| {
            f.scall(DELEGATED, "<init>", "(Ljava/util/concurrent/ExecutorService;)V", &[f.param(0), f.param(1)]);
            f.ret_void()
        }),
        (AUTO_SHUTDOWN, "shutdown", "()V") => Native(|f| {
            f.scall(DELEGATED, "shutdown", "()V", &[f.param(0)]);
            f.ret_void()
        }),
        (AUTO_SHUTDOWN, "shutdownNow", "()Ljava/util/List;") => {
            Native(|f| f.ret(f.scall(DELEGATED, "shutdownNow", "()Ljava/util/List;", &[f.param(0)])))
        }
        // The common pool, made by the initializer of `ForkJoinPool`: the
        // JDK reads system properties first, of which none is set here,
        // and would make the factory and the handler they name by
        // reflection.
        (FORK_JOIN_POOL, "<init>", "(B)V") => Native(common_pool),
        // The exception of a task that failed, which the JDK makes again,
        // by reflection, of the class of the one another thread threw,
        // with that one as its cause: here it is the one thrown (as
        // `java` gives it when the class has no constructor it knows).
        (FORK_JOIN_TASK, "getThrowableException", "()Ljava/lang/Throwable;") => Native(|f| {
            let aux = f.get(f.param(0), FORK_JOIN_TASK, "aux");
            f.if_(aux.eq(0), || f.ret(f.null()));
            f.ret(f.get(aux, "java/util/concurrent/ForkJoinTask$Aux", "ex"))
        }),
        // The same in JDK 25, which wraps it in an `ExecutionException`
        // for `get`, and gives a `CancellationException` for a task
        // cancelled.
        (FORK_JOIN_TASK, "getException", "(Z)Ljava/lang/Throwable;") => Native(|f| {
            // `ABNORMAL` and `THROWN` of `ForkJoinTask`.
            const ABNORMAL: i64 = 1 << 16;
            const THROWN: i64 = 1 << 17;
            let (this, wrapped) = (f.param(0), f.param(1));
            let status = crate::threads::load(f, 4, this.offset(f.field_at(FORK_JOIN_TASK, "status").0 as i64)).int();
            f.if_(status.sge(0) | (status & ABNORMAL).eq(0), || f.ret(f.null()));
            let ex = f.var_of(f.null());
            let aux = f.get(this, FORK_JOIN_TASK, "aux");
            f.if_((status & THROWN).ne(0) & aux.ne(0), || {
                ex.set(f.get(aux, "java/util/concurrent/ForkJoinTask$Aux", "ex"))
            });
            f.if_(ex.get().eq(0), || f.ret(f.exception("java/util/concurrent/CancellationException", f.null())));
            f.if_(wrapped.ne(0), || {
                const EXECUTION: &str = "java/util/concurrent/ExecutionException";
                if let Ok(c) = f.w.class(EXECUTION) {
                    f.w.instantiate(&c);
                }
                let e = f.h("new", &[f.class_ptr(EXECUTION)]);
                f.scall(EXECUTION, "<init>", "(Ljava/lang/Throwable;)V", &[e, ex.get()]);
                f.ret(e)
            });
            f.ret(ex.get())
        }),
        // The threads of a pool of `java.util.concurrent`
        // (`ForkJoinPool`), of the default factory: without the class
        // loader of the system and the context of access control of the
        // JDK, which there are none of (the common pool of JDK 25 makes
        // them in a group of their own, which nothing here reads).
        ("java/util/concurrent/ForkJoinPool$DefaultForkJoinWorkerThreadFactory", "newThread", _) => Native(|f| {
            const WORKER: &str = "java/util/concurrent/ForkJoinWorkerThread";
            if let Ok(c) = f.w.class(WORKER) {
                f.w.instantiate(&c);
            }
            let pool = f.param(1);
            f.null_check(pool);
            let thread = f.h("new", &[f.class_ptr(WORKER)]);
            let desc = "(Ljava/lang/ThreadGroup;Ljava/util/concurrent/ForkJoinPool;ZZ)V";
            f.scall(WORKER, "<init>", desc, &[thread, f.null(), pool, f.i32(0), f.i32(0)]);
            f.ret(thread)
        }),
        (UNSAFE, "fullFence" | "loadFence" | "storeFence" | "storeStoreFence" | "loadLoadFence", "()V")
        | (
            "java/lang/invoke/VarHandle",
            "fullFence" | "acquireFence" | "releaseFence" | "loadLoadFence" | "storeStoreFence",
            "()V",
        ) => Native(|f| {
            crate::threads::fence(f);
            f.ret_void()
        }),
        // The values of the `ThreadLocal`s of a thread: keys (held by weak
        // references) and values in turn in an array its `Thread` holds.
        (THREAD_LOCAL, "get" | "getCarrierThreadLocal", "()Ljava/lang/Object;") => Native(|f| {
            let this = f.param(0);
            let at = thread_local(f, this, false);
            f.if_(at.ne(0), || f.ret(at.load(Ptr, 8)));
            let value = f.vcall(THREAD_LOCAL, "initialValue", "()Ljava/lang/Object;", &[this]);
            thread_local(f, this, true).store(8, value);
            f.ret(value)
        }),
        (THREAD_LOCAL, "set" | "setCarrierThreadLocal", "(Ljava/lang/Object;)V") => Native(|f| {
            thread_local(f, f.param(0), true).store(8, f.param(1));
            f.ret_void()
        }),
        (THREAD_LOCAL, "remove" | "removeCarrierThreadLocal", "()V") => Native(|f| {
            let at = thread_local(f, f.param(0), false);
            f.if_(at.ne(0), || {
                at.store(0, f.null());
                at.store(8, f.null());
            });
            f.ret_void()
        }),
        (THREAD_LOCAL, "isPresent" | "isCarrierThreadLocalPresent", "()Z") => {
            Native(|f| f.ret(thread_local(f, f.param(0), false).ne(0).zext(I32)))
        }
        // The map of the JDK is not used: no `Thread` has one to inherit.
        (THREAD_LOCAL, "createInheritedMap", _) => {
            Native(|f| f.unsupported("the values a new thread inherits (InheritableThreadLocal)"))
        }
        _ => return None,
    }))
}

/// `ReferenceQueue.poll`: the references the collector cleared go to
/// their queues first (`jvm.ref.drain`), then the bytecode of the JDK's
/// method, with the lock of JDK 21 (a `ReentrantLock`) or the monitor of
/// JDK 25.
fn poll_queue(f: &Fb) {
    const DESC: &str = "()Ljava/lang/ref/Reference;";
    const LOCK: &str = "java/util/concurrent/locks/ReentrantLock";
    let this = f.param(0);
    f.h("ref.drain", &[]);
    f.if_(f.get(this, QUEUE, "head").eq(0), || f.ret(f.null()));
    let lock = f.get(this, QUEUE, "lock");
    if f.w.class(QUEUE).is_ok_and(|c| c.field("notEmpty").is_some()) {
        f.vcall(LOCK, "lock", "()V", &[lock]);
        let r = f.scall(QUEUE, "poll0", DESC, &[this]);
        f.vcall(LOCK, "unlock", "()V", &[lock]);
        f.ret(r)
    } else if f.w.threads {
        f.h("monitor.enter", &[lock]);
        let r = f.scall(QUEUE, "poll0", DESC, &[this]);
        f.h("monitor.exit", &[lock]);
        f.ret(r)
    } else {
        f.ret(f.scall(QUEUE, "poll0", DESC, &[this]))
    }
}

/// `ReferenceQueue.enqueue0` in a program of one thread: the bytecode
/// of the JDK, but for the notification of the threads that wait on the
/// queue (`notifyAll` of JDK 25, which would make the program one of
/// several threads; `signal` of JDK 21), of which there are none. There
/// are no `FinalReference`s to count.
fn enqueue_alone(f: &Fb) {
    let (this, r) = (f.param(0), f.param(1));
    let none = if f.w.class(QUEUE).is_ok_and(|c| c.fields.iter().any(|x| x.is_static && x.name == "NULL_QUEUE")) {
        "NULL_QUEUE"
    } else {
        "NULL"
    };
    let enqueued = f.static_field(QUEUE, "ENQUEUED").load(Ptr, 0);
    let queue = f.get(r, REFERENCE, "queue");
    f.if_(queue.eq(f.static_field(QUEUE, none).load(Ptr, 0)) | queue.eq(enqueued), || f.ret(f.i32(0)));
    let head = f.get(this, QUEUE, "head");
    f.put(r, REFERENCE, "next", f.select(head.eq(0), r, head));
    f.put(this, QUEUE, "head", r);
    f.put(this, QUEUE, "queueLength", f.get(this, QUEUE, "queueLength") + 1);
    f.put(r, REFERENCE, "queue", enqueued);
    f.ret(f.i32(1))
}

/// `ReferenceQueue.remove`, with a timeout in milliseconds (0 for none):
/// polls the queue, which takes what the collector cleared, and sleeps
/// 10 ms at most between two polls, until a reference comes or the time
/// is out. The collector may run in any thread, which tells no queue: the
/// one that waits looks again.
fn remove_from_queue<'a>(f: &'a Fb<'a>, timeout: V<'a>) {
    let this = f.param(0);
    f.if_(timeout.slt(0), || f.throw_new("java/lang/IllegalArgumentException", f.lit("Negative timeout value")));
    let now = || f.scall("java/lang/System", "nanoTime", "()J", &[]);
    let start = now();
    f.loop_(|| {
        let r = f.vcall(QUEUE, "poll", "()Ljava/lang/ref/Reference;", &[this]);
        f.if_(r.ne(0), || f.ret(r));
        let slice = f.var_of(f.i64(10));
        f.if_(timeout.ne(0), || {
            let left = timeout - (now() - start).sdiv(1_000_000);
            f.if_(left.sle(0), || f.ret(f.null()));
            f.if_(left.slt(10), || slice.set(left));
        });
        f.scall(THREAD, "sleep", "(J)V", &[slice.get()]);
    });
    f.trap();
}

/// `ForkJoinPool(byte)`: the common pool, as the JDK makes it when no
/// system property sets it up: as many threads as the processors but one
/// (at least one), the default factory, no handler of exceptions, at most
/// 256 spare threads, that live 60 s without work. The fields differ from
/// JDK 21 to JDK 25 (which has `poolName`); so do the flags of `config`.
fn common_pool(f: &Fb) {
    const QUEUES: &str = "[Ljava/util/concurrent/ForkJoinPool$WorkQueue;";
    const NAME: &str = "ForkJoinPool.commonPool";
    let this = f.param(0);
    f.scall("java/util/concurrent/AbstractExecutorService", "<init>", "()V", &[this]);
    let runtime = f.scall("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", &[]);
    let processors = f.vcall("java/lang/Runtime", "availableProcessors", "()I", &[runtime]);
    let p = f.var_of(processors - 1);
    f.if_(p.get().slt(1), || p.set(f.i32(1)));
    f.if_(p.get().sgt(0x7fff), || p.set(f.i32(0x7fff)));
    let p = p.get();
    // Twice the power of two that is not below the parallelism.
    let size = f.var_of(f.i32(2));
    f.while_(|| size.get().slt(p * 2), || size.set(size.get() * 2));
    let jdk25 = f.w.class(FORK_JOIN_POOL).is_ok_and(|c| c.field("poolName").is_some());
    if jdk25 {
        f.if_(size.get().slt(16), || size.set(f.i32(16)));
    }
    f.put(this, FORK_JOIN_POOL, "parallelism", p);
    let factory = f.static_field(FORK_JOIN_POOL, "defaultForkJoinWorkerThreadFactory").load(Ptr, 0);
    f.put(this, FORK_JOIN_POOL, "factory", factory);
    f.put(this, FORK_JOIN_POOL, "ueh", f.null());
    f.put(this, FORK_JOIN_POOL, "keepAlive", f.i64(60_000));
    f.put(this, FORK_JOIN_POOL, "saturate", f.null());
    f.put(this, FORK_JOIN_POOL, "workerNamePrefix", f.null());
    if jdk25 {
        // The spares above the 32 bits of the parallelism preset (none),
        // and the bit of the common pool.
        f.put(this, FORK_JOIN_POOL, "config", f.i64((256 << 32) | (1 << 48)));
        f.put(this, FORK_JOIN_POOL, "poolName", f.lit(NAME));
    } else {
        // `ISCOMMON`, and the spares above the least number of threads.
        f.put(this, FORK_JOIN_POOL, "config", f.i32(1 << 20));
        f.put(this, FORK_JOIN_POOL, "bounds", f.i64(1 | (256 << 16)));
        const LOCK: &str = "java/util/concurrent/locks/ReentrantLock";
        if let Ok(c) = f.w.class(LOCK) {
            f.w.instantiate(&c);
        }
        let lock = f.h("new", &[f.class_ptr(LOCK)]);
        f.scall(LOCK, "<init>", "()V", &[lock]);
        f.put(this, FORK_JOIN_POOL, "registrationLock", lock);
    }
    f.put(this, FORK_JOIN_POOL, "queues", f.h("array", &[f.class_ptr(QUEUES), size.get()]));
    let desc = "(Ljava/lang/String;)Ljdk/internal/vm/SharedThreadContainer;";
    let container = f.scall("jdk/internal/vm/SharedThreadContainer", "create", desc, &[f.lit(NAME)]);
    f.put(this, FORK_JOIN_POOL, "container", container);
    f.ret_void()
}

/// The place of the value of the `ThreadLocal` `key` in the thread that
/// runs: the address of the key in the array of its `Thread`, then the
/// value. Null if it has none, unless `make`.
///
/// The keys are held by `WeakReference`s, as in the map of the JDK: the
/// value of a `ThreadLocal` the program no longer reaches goes when the
/// thread next looks through its array, and its place is taken again.
fn thread_local<'a>(f: &'a Fb<'a>, key: V<'a>, make: bool) -> V<'a> {
    const OBJECTS: &str = "[Ljava/lang/Object;";
    const WEAK: &str = "java/lang/ref/WeakReference";
    let (found, free) = (f.var_of(f.null()), f.var_of(f.null()));
    look_up_local(f, key, found, free);
    if make {
        f.if_(found.get().eq(0), || {
            if let Ok(c) = f.w.class(WEAK) {
                f.w.instantiate(&c);
            }
            let weak = f.h("new", &[f.class_ptr(WEAK)]);
            f.scall(WEAK, "<init>", "(Ljava/lang/Object;)V", &[weak, key]);
            // The allocation may have collected: the places are found again.
            look_up_local(f, key, found, free);
            f.if_(free.get().eq(0), || {
                // A larger array, the keys and values copied.
                let thread = f.h("thread.current", &[]);
                let list = f.get(thread, THREAD, "$locals");
                let n = f.var(I32);
                f.if_(list.ne(0), || n.set(f.len(list)));
                let n = n.get();
                let grown = f.h("array", &[f.class_ptr(OBJECTS), n * 2 + 8]);
                let list = f.get(thread, THREAD, "$locals");
                let i = f.var(I32);
                f.while_(
                    || i.get().slt(n),
                    || {
                        f.data(grown).index(i.get(), 8).store(0, f.data(list).index(i.get(), 8).load(Ptr, 0));
                        i.add(1);
                    },
                );
                f.put(thread, THREAD, "$locals", grown);
                free.set(f.data(grown).index(n, 8));
            });
            free.get().store(0, weak);
            found.set(free.get());
        });
    }
    found.get()
}

/// Looks for the `ThreadLocal` `key` in the array of the running thread:
/// sets `found` to its place, or null, and `free` to the first free place
/// before it, or null. The places of the keys the collector cleared are
/// freed on the way.
fn look_up_local<'a>(f: &'a Fb<'a>, key: V<'a>, found: crate::emit::Var<'a>, free: crate::emit::Var<'a>) {
    found.set(f.null());
    free.set(f.null());
    let thread = f.h("thread.current", &[]);
    let list = f.get(thread, THREAD, "$locals");
    f.if_(list.ne(0), || {
        let i = f.var(I32);
        f.while_(
            || i.get().slt(f.len(list)),
            || {
                let at = f.data(list).index(i.get(), 8);
                i.add(2);
                let weak = at.load(Ptr, 0);
                f.if_(weak.ne(0), || {
                    let k = f.get(weak, REFERENCE, REFERENT);
                    f.if_(k.eq(key), || {
                        found.set(at);
                        f.break_()
                    });
                    f.if_(k.eq(0), || {
                        at.store(0, f.null());
                        at.store(8, f.null());
                    });
                });
                f.if_(at.load(Ptr, 0).eq(0) & free.get().eq(0), || free.set(at));
            },
        );
    });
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

/// A separator of a locale, kept in its field `field`; `us` without one.
fn separator(f: &Fb<'_>, field: &str, us: char) {
    let locale = f.param(0);
    f.if_(locale.eq(0), || f.ret(f.i32(us as i64)));
    f.ret(f.get(locale, "java/util/Locale", field))
}

/// `Thread.currentThread()`: the main thread, made the first time it is
/// asked for, as `java` has it: named `main`, its number 1 (3 in JDK
/// 25), of the
/// priority 5, running, in the group `main` of the group `system`.
pub(crate) fn main_thread(f: &Fb) {
    const CELL: &str = "jvm.thread.main";
    const HOLDER: &str = "java/lang/Thread$FieldHolder";
    const GROUP: &str = "java/lang/ThreadGroup";
    let w = f.w;
    if !w.has_data(CELL) {
        w.root(CELL, 0, 1);
        w.add_data(ryvex_ir::Data {
            name: CELL.into(),
            linkage: ryvex_ir::Linkage::Local,
            writable: true,
            align: 8,
            bytes: vec![0; 8],
            zeros: 0,
            section: None,
            relocs: vec![],
        });
    }
    let cell = f.addr(CELL);
    let thread = cell.load(Ptr, 0);
    f.if_(thread.ne(0), || f.ret(thread));
    // An object of a class of the JDK, made without its constructor.
    let make = |class: &str| {
        if let Ok(c) = w.class(class) {
            w.instantiate(&c);
        }
        f.h("new", &[f.class_ptr(class)])
    };
    // Sets a field the class has, in the JDK of this release.
    let set = |object: V, class: &str, field: &str, value: V| {
        if let Some(x) = w.class(class).ok().and_then(|c| c.field(field).map(|x| x.offset)) {
            object.store(x as i32, value);
        }
    };
    let thread = make(THREAD);
    cell.store(0, thread);
    set(thread, THREAD, "name", f.lit("main"));
    // The number of the main thread: 1, or the constant of the JDK that
    // says otherwise (3 in JDK 25).
    let primordial = w.class(THREAD).ok().and_then(|c| {
        let field = c.fields.iter().find(|x| x.is_static && x.name == "PRIMORDIAL_TID")?;
        match w.file(c.file?).ok()?.constant(field.constant?).ok()? {
            crate::classfile::Constant::Long(tid) => Some(*tid),
            _ => None,
        }
    });
    set(thread, THREAD, "tid", f.i64(primordial.unwrap_or(1)));
    set(thread, THREAD, "interruptLock", make("java/lang/Object"));
    // The thread of the virtual machine, of which the JDK only asks
    // whether there is one: it is alive.
    set(thread, THREAD, "eetop", f.i64(1));
    let system = make(GROUP);
    set(system, GROUP, "name", f.lit("system"));
    set(system, GROUP, "maxPriority", f.i32(10));
    let group = make(GROUP);
    set(group, GROUP, "parent", system);
    set(group, GROUP, "name", f.lit("main"));
    set(group, GROUP, "maxPriority", f.i32(10));
    let holder = make(HOLDER);
    set(holder, HOLDER, "group", group);
    set(holder, HOLDER, "priority", f.i32(5));
    // Alive and runnable (`JVMTI_THREAD_STATE_ALIVE | RUNNABLE`).
    set(holder, HOLDER, "threadStatus", f.i32(5));
    set(thread, THREAD, "holder", holder);
    f.ret(thread)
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
