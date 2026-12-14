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
//! [`parse_class`] reads a class file (JVMS 4) of Java 1.0.2 to 25,
//! [`read_jar`] the class files of an archive and the `Main-Class` of its
//! manifest. [`import`] translates the `main` of one class and all it
//! reaches: methods that are never called are not translated, so what
//! they use need not be supported. The module exports `main`, uses only
//! the `write` and `exit` system operations, and passes the verifier.
//! Its data is in the byte order of [`Options::byte_order`], which is to
//! be that of the target the module is compiled for.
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
//! A small library is built in the IR by this crate (`library`), and is
//! all a program needs that stays within it. It has `Object`, `Class`
//! (`getName`, `getSimpleName`, `isPrimitive`; `int.class` and the other
//! classes of the primitive types), `String`, `StringBuilder`,
//! `StringBuffer`, `CharSequence`, `Appendable`, `Character`, the boxes of
//! the primitive types with their caches, `Math` and `StrictMath` (exact
//! operations only: `sqrt`, `floor`, `ceil`, `rint`, `round`, `abs`,
//! `min`, `max`, `signum`, `floorDiv`, `floorMod`, the `Exact` family;
//! the others come from the JDK, see below),
//! `System` (`out`, `err`, `exit`, `arraycopy`, `identityHashCode`,
//! `lineSeparator`, `gc`, `nanoTime`, `currentTimeMillis`, and
//! `getProperty` for the properties whose values do not depend on the
//! machine: `line.separator`, `file.separator`, `path.separator`,
//! `file.encoding`), `Runtime`
//! (`gc`, `maxMemory`, `totalMemory`, `freeMemory`,
//! `availableProcessors`, `exit`, `halt`), `PrintStream` (`print`,
//! `println`, `flush`), `Objects`, `Enum`, `Record`, `Throwable` and the
//! usual exceptions and errors, `StackTraceElement`, `Locale` (its
//! constants, from `ROOT`, `US` and `FRANCE` to `TAIWAN`, with their
//! names, tags, hash codes and the separators of their formats), and the
//! interfaces `Comparable`,
//! `Runnable`, `Iterable`, `AutoCloseable` and those of
//! `java.util.function` (their abstract method only, not `andThen` and
//! the like, unless a JDK is given).
//!
//! `String.getBytes` and the constructors of `String` from bytes know
//! UTF-8 (the default), ISO-8859-1, US-ASCII, UTF-16, UTF-16BE and
//! UTF-16LE, by `Charset` or by name, and replace what is not well formed
//! as the JDK does.
//!
//! `Double.toString` and `Float.toString` give the shortest decimal that
//! reads back as the same number, the closest one if several are as
//! short, as the JDK does since Java 19 (R. Giulietti, "The Schubfach way
//! to render doubles", 2020).
//!
//! # The classes of the JDK
//!
//! [`import_with`] is given an installed JDK ([`Jdk`]), and takes from
//! its `java.base` what the program names that neither it nor the class
//! library has: `java.util.ArrayList` is then the bytecode of that JDK,
//! translated like the classes of the program, and only as far as the
//! program reaches it. Nothing of a JDK is in this crate or in what it
//! is distributed with: the classes are those of the JDK of whoever
//! compiles the program, and go into that program as they would be loaded
//! from that JDK by `java` (the module [`jdk`] says how they are read:
//! from `jmods/java.base.jmod`, or else from the runtime image
//! `lib/modules`, which is all some JDKs have).
//! The classes of JDK 21 and of JDK 25 are used, the two the tests run
//! with; another release is refused, for a program that needs it.
//!
//! A class is looked for in the program, then in the class library, then
//! in the JDK. Three things come from the JDK although the library has
//! the class: an interface of which the library has the abstract methods
//! only (`Comparable`, `Iterable`, `java.util.function`...) is the one of
//! the JDK, with its default and static methods; a static method the
//! library lacks in one of its classes (`Integer.rotateLeft`,
//! `StrictMath.sin`) is the one of the JDK; and so is an instance method
//! the library lacks in `String`, `StringBuilder`, `StringBuffer`,
//! `Character` and the boxes (`String.split`, `String.formatted`), final
//! classes whose fields that bytecode only reaches through methods the
//! library has. Nothing else: these classes, `Throwable`, `System` and
//! `Class` stay those of the library, whose objects have another layout,
//! so that the bytecode of the JDK that would read what only its own
//! class has (a field of `AbstractStringBuilder`, the static fields
//! `Math` and `StrictMath` do not keep in the library) is refused with
//! the member it names. A program the library alone runs is translated
//! without reading the JDK at all, and gives the module [`import`]
//! gives.
//!
//! What runs, each with a differential test against `java`
//! (`tests/jdk.rs`): `ArrayList`, `LinkedList`, `ArrayDeque`,
//! `PriorityQueue`, `HashMap` (with buckets that become trees), `HashSet`,
//! `LinkedHashMap`, `LinkedHashSet`, `TreeMap`, `TreeSet` and their views,
//! iterators and `for` over them, `List.of`, `Map.of`, `Set.of`,
//! `Collections` (`sort`, `reverse`, `max`, `min`, `binarySearch`,
//! `unmodifiableList`, `emptyList`...), `Arrays` (`sort` of every type,
//! `binarySearch`, `fill`, `copyOf`, `equals`, `hashCode`, `toString`,
//! `asList`), `Comparator` with its combinators, `Optional`, `Objects`;
//! `StrictMath`, the methods of `Math` but those below, and `BigInteger`
//! (`tests/java/JdkMath.java`);
//! `String.format`, `formatted` and `printf` with `%d`, `%s`, `%x`, `%o`,
//! `%f`, `%e`, `%g`, `%c`, `%b`, `%n`, `%%`, widths, precisions and flags
//! (`JdkFormat.java`); `java.util.regex` (`matches`, `find`, `group`,
//! named groups, `replaceAll`, `split`, `String.matches` and
//! `replaceAll`; `JdkRegex.java`); and streams run in sequence
//! (`IntStream.range`, `stream()`, `map`, `filter`, `sorted`, `reduce`,
//! `sum`, `collect` with `Collectors.toList`, `joining`, `groupingBy`,
//! `Stream.toList`, `CharSequence.chars`, `Arrays.stream`; `EnumMap`,
//! `EnumSet`, `StringJoiner`; `JdkStreams.java`); the atomic classes
//! (`AtomicInteger`, `AtomicReference`, their arrays, `LongAdder`),
//! `java.util.Random` (the numbers of `java` for a seed),
//! `Collections.shuffle`, `ConcurrentHashMap` and the other collections
//! of `java.util.concurrent`, `ThreadLocal` and `Thread.currentThread()`
//! (`JdkAtomics.java`); weak, soft and phantom references, their queues
//! and `WeakHashMap` (`JdkWeak.java`, see below); threads (see below:
//! `ThreadsJoin.java`, `ThreadsCounters.java`, `ThreadsWaitNotify.java`,
//! `ThreadsConcurrent.java`, `ThreadsExceptions.java`, `ThreadsGc.java`,
//! `ThreadsExecutors.java`, `ThreadsCompletable.java`,
//! `ThreadsForkJoin.java`, `ThreadsParallel.java`, `ThreadsWeak.java`, in
//! `tests/threads.rs`);
//! and `Double.parseDouble`,
//! `Float.parseFloat`, the charsets above and the locales of `Locale` in
//! formats (`JdkText.java`).
//!
//! The default locale is `Locale.US`, as `java` has it with
//! `LANG=C`: a format uses its symbols (`.` and `,`). A format in another
//! constant of `Locale` uses its decimal separator (`,` for `FRANCE`,
//! `GERMANY`, `ITALY` and their languages); the locale data of the JDK,
//! which a format needs to group digits in a locale other than `US` or
//! for dates, is not read (see below).
//!
//! ## Substitutions
//!
//! Some methods of the JDK cannot be translated: they are native, or
//! reach into the virtual machine. The table in `subst` is consulted
//! before the bytecode of a class of the JDK, and replaces them:
//!
//! | Method | In its place |
//! |---|---|
//! | `jdk.internal.util.Preconditions.checkIndex`, `checkFromToIndex`, `checkFromIndexSize` (with the formatter of `IndexOutOfBoundsException`) | the same checks and messages, built in |
//! | `java.util.Arrays.copyOf`, `copyOfRange` with a class | a new array of that class and `System.arraycopy` |
//! | `java.lang.reflect.Array.newInstance(Class, int)` | a new array of the class, if the program has its array class |
//! | `jdk.internal.util.ArraysSupport.mismatch` | a loop over the elements (with the rule of the JDK for NaN) |
//! | `java.util.HashMap.comparableClassFor` | the class for `String` and the boxes, none for a class that is not `Comparable`; a key of another `Comparable` class in a bucket that becomes a tree ends the program (see below) |
//! | `jdk.internal.misc.CDS.initializeFromArchive`, `getRandomSeedForDumping` | nothing, and 0: there is no archive of classes |
//! | the static fields `ARRAY_*_BASE_OFFSET` and `ARRAY_*_INDEX_SCALE` of `jdk.internal.misc.Unsafe` | 16 and the size of an element, as arrays are laid out here, without the initializer of the class: the sort of JDK 25 passes them to methods that do not use them |
//! | the initializers of `jdk.internal.util.ArraysSupport` and `jdk.internal.misc.Unsafe`; those of `java.util.Arrays$LegacyMergeSort`, `BigInteger$RecursiveOp` and the two `Tripwire` | nothing; zeros: the first only serve what is cut below, the others read system properties that are not set |
//! | `jdk.internal.access.SharedSecrets.getJavaLangAccess`, `getJavaUtilCollectionAccess` | null; the calls of the few methods of these the classes above use (`join`, `newStringNoRepl`, `getEnumConstantsShared`, `listFromTrustedArray`...) are calls of the library, the others are refused |
//! | `String.COMPACT_STRINGS`, the static fields of `Math` and `StrictMath` | true; the initializer of the JDK's class |
//! | `java.util.Formatter.getZero`, `getDecimalSeparator`, `getGroupingSeparator`, `getMinusSign` | the symbols of the locale, which the `Locale` of the library keeps |
//! | `java.nio.charset.Charset.<init>` | the same, without asking the class loader of the charset |
//! | `Charset.defaultCharset`, `Charset.forName` | `StandardCharsets.UTF_8`; the charset of `StandardCharsets` of that name (the JDK finds the others by reflection) |
//! | the atomic operations of `jdk.internal.misc.Unsafe` on the fields of objects and the elements of arrays (`compareAndSet*`, `compareAndExchange*`, `get*`/`put*` in every mode, `getAndAdd*`, `getAndSet*`, the bitwise ones), `objectFieldOffset`, `arrayBaseOffset`, `arrayIndexScale`, the fences | loads, stores and their combinations in a program of one thread, the atomic operations of the machine in one that starts threads; the offsets of this layout, resolved when the field is named by a constant |
//! | `MethodHandles.lookup`, `privateLookupIn`, `Lookup.findVarHandle`, `findStaticVarHandle`, `MethodHandles.arrayElementVarHandle` in the JDK, with constant classes and names, and the access modes of these `VarHandle`s | a constant handle, and its accesses as above, inlined at each call |
//! | `Thread.currentThread`, `ThreadLocal` | the main thread, an object made at the first call (named `main`, with the number and the groups `java` gives it), or the `Thread` of the running thread; the value of a `ThreadLocal` in two fields of its own, or in an array of keys (each held by a `WeakReference`, as in the map of the JDK) and values of each `Thread` |
//! | with threads: `Thread.start0`, `run`, `sleepNanos`, `yield0`, `interrupt0`, `holdsLock`, `getContextClassLoader`, `Thread$ThreadIdentifiers.next`, `Thread$ThreadNumbering.next`; `Unsafe.park`, `unpark`, `LockSupport.park*`, `unpark`; `SharedThreadContainer.create` and `start`, `ThreadContainers.registerContainer` | a thread of the system; its task; the functions of `threads`; the context of the `Thread`, null unless set; counters; waiting on the futex of the thread; a container that only starts its threads |
//! | with threads: `ForkJoinPool(byte)`, `DefaultForkJoinWorkerThreadFactory.newThread`, `ForkJoinTask.getThrowableException` (JDK 21) and `getException` (JDK 25), `Runtime.availableProcessors` | the common pool as the JDK makes it when no system property sets it up (the processors but one); a worker without the class loader of the system; the exception the task threw, not one made again by reflection; the processors the system lets the program use (`sched_getaffinity`, 1 in a program of one thread) |
//! | `Unsafe.staticFieldBase` and `staticFieldOffset` of a constant field, `Reference.reachabilityFence`, `Executors$AutoShutdownDelegatedExecutorService` | the statics of the class and the offset in them; nothing; an executor of one thread that the program shuts down (no cleaner does) |
//! | `Reference.get0`, `refersTo0`, `clear0` (and those of `PhantomReference`) | the field `referent`, which the collector reads apart and clears (see `gc`) |
//! | `ReferenceQueue.poll`, `remove(long)`, `remove()` | the references the collector cleared are given to their queues first (`jvm.ref.drain`, the work of the thread `Reference Handler` of the JDK, which is not started), then the queue is polled; `remove` polls again every 10 ms at most until a reference comes or its time is out |
//! | in a program of one thread: `ReferenceQueue.enqueue0` | the same, without the notification of the threads that wait (`notifyAll` in JDK 25), of which there are none |
//! | `AtomicLong.VMSupportsCS8`, `jdk.internal.misc.VM.initialize`, `VM.getSavedProperty`, `AccessController.doPrivileged` | true; the level of a booted JDK; null, as no option sets a property; the action, run |
//! | in a program of one thread: `ForkJoinTask.invoke` and `join`, for the tasks `BigInteger` makes to multiply large numbers | the task, run in the thread of the program |
//! | `jdk.internal.util.DecimalDigits.uncheckedPutCharLatin1`, `uncheckedPutCharUTF16` | the same stores, without `Unsafe` |
//!
//! ## What is cut
//!
//! What follows is refused when the program reaches it, by an error of
//! the import that names the method, the reason and the way from `main`:
//!
//! ```text
//! java.lang.ref.Cleaner.create()Ljava/lang/ref/Cleaner; is not supported: cleaners and finalizers (java.lang.ref.Cleaner): there is no thread that runs them
//!   reached from Main.later(Ljava/lang/Runnable;)V
//!   from Main.main([Ljava/lang/String;)V
//! ```
//!
//! | Cut | What needs it |
//! |---|---|
//! | `jdk.internal.misc.Unsafe` beyond the substitutions above | the memory outside the heap (`ByteBuffer.allocateDirect`) |
//! | `jdk.internal.access.SharedSecrets` beyond the two methods above | the inside of `java.lang` of the JDK |
//! | `Math.sin`, `cos`, `tan`, `exp`, `log`, `log10`, `pow` (and `cbrt`, `tanh` with JDK 25) in the program | `java` computes them with code of the machine (the intrinsics of HotSpot), whose results differ from those of `StrictMath` in the last bit for some arguments; the program is told to use `StrictMath` |
//! | `java.lang.reflect`, `java.lang.invoke` beyond the substitutions above | reflection and method handles |
//! | `java.lang.ref.Cleaner`, `FinalReference`, `jdk.internal.ref` | cleaners and finalizers, which a thread of the JDK runs |
//! | `jdk.internal.misc.CDS` beyond the two methods above | the archive of classes |
//! | `ArraysSupport.vectorizedMismatch`, the other methods of `Preconditions` that take a formatter | not reached by the classes above |
//! | every other native method | `"a native method, which is not supported"` |
//!
//! Some refusals come when the program runs, where the import cannot
//! know: they write `ryvex-jvm: not supported: ...` and end the program
//! with status 70. They are a key of a `Comparable` class other than
//! `String` and the boxes in a bucket of a `HashMap` that becomes a tree
//! (the JDK finds by reflection whether the class compares with itself),
//! `Class.newInstance` and
//! `Class.getGenericInterfaces`; and, in formats and regular expressions,
//! what needs data of the JDK that is not in its classes: a format in a
//! locale other than `Locale.US` that groups digits (`%,d`), dates and
//! times (`%t`), `java.text` (`DecimalFormat`), the names of the
//! characters of Unicode (`\N{...}`) and its normalization
//! (`Pattern.CANON_EQ`). So are a charset other than those above
//! (`getBytes("windows-1252")`: whether the JDK has it is not known), a
//! system property whose value is that of the installation of `java` or
//! of the machine (`java.version`, `user.dir`...), waiting for another
//! thread in a program that starts none (`LockSupport.park`, which would
//! wait for ever), `Thread.holdsLock` there, `InheritableThreadLocal`,
//! and the seeds of `SecureRandom`.
//!
//! # Threads
//!
//! A program that starts threads (`Thread.start`, through `new Thread`,
//! a pool of `Executors`...), waits (`Object.wait`, `Thread.sleep`), or
//! gives work to the pools of `ForkJoinPool` (a parallel stream,
//! `Arrays.parallelSort`, `CompletableFuture.supplyAsync`,
//! `BigInteger.parallelMultiply`, `ForkJoinTask.fork`), is translated for
//! several threads; the import finds it by itself.
//! Each `Thread` is a thread of Linux, made with `clone` without a C
//! library, on x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 (LE,
//! and BE with ELFv2), s390x, MIPS64 (both byte orders) and SPARC64
//! (natively on x86-64; the others under the user mode of `qemu` in the
//! tests, the only place they have run); the linking of such a module for
//! another target is refused with a message. What a thread has of its
//! own, the collector that stops them all at safepoints, the monitors and
//! the order of memory are described in the module `threads`:
//!
//! - `synchronized` methods and blocks, `Object.wait`, `notify`,
//!   `notifyAll`, `Thread.join`, `sleep`, `interrupt`, `yield`,
//!   `holdsLock`, `isAlive`, daemons; `volatile` fields, the atomic
//!   classes and the access modes of `VarHandle`s, sequentially
//!   consistent; `java.util.concurrent` from the bytecode of the JDK:
//!   `ReentrantLock`, `Condition`, `CountDownLatch`, `ConcurrentHashMap`,
//!   `LinkedBlockingQueue`, `ArrayBlockingQueue` and its iterators,
//!   `Semaphore`, `CyclicBarrier`, the executors of `Executors` (fixed,
//!   cached, single, scheduled) with `submit`,
//!   `invokeAll`, `invokeAny`, `Future.get`, `ExecutorCompletionService`,
//!   `shutdown` and `awaitTermination`; `CompletableFuture`
//!   (`supplyAsync`, `thenApply`, `thenCombine`, `thenCompose`, `allOf`,
//!   `join`...); `ForkJoinPool`, its common pool and its tasks
//!   (`RecursiveTask`, `RecursiveAction`, `CountedCompleter`, `fork`,
//!   `join`, `invokeAll`), with as many threads as the system gives the
//!   program processors (`Runtime.availableProcessors`); and what runs in
//!   them: parallel streams, `Arrays.parallelSort`, `parallelPrefix`,
//!   `parallelSetAll`, the bulk operations of `ConcurrentHashMap`,
//!   `BigInteger.parallelMultiply`.
//! - An exception a thread leaves goes to its handler, or is printed as
//!   `java` prints it (`Exception in thread "Thread-0" ...`, without the
//!   frames); the program goes on, and ends when `main` and the threads
//!   that are not daemons have ended, or at `System.exit`.
//! - A `ThreadLocal` has a value in each thread, which goes once the
//!   `ThreadLocal` cannot be reached (its key is held by a weak
//!   reference); `InheritableThreadLocal` gives a new thread nothing
//!   (refused when it would).
//! - References (`WeakReference`, `SoftReference`, `PhantomReference`,
//!   `WeakHashMap`, the iterators of `ArrayBlockingQueue`) are cleared by
//!   the collector while the threads are stopped. Those it cleared go to
//!   their queues in the thread that next calls `System.gc()`,
//!   `ReferenceQueue.poll` or `remove` (there is no thread `Reference
//!   Handler`); a thread in `ReferenceQueue.remove` polls every 10 ms.
//! - The threads stop for a collection where the bytecode branches back
//!   and where they wait: a thread that runs a long recursion without a
//!   loop holds up the collection another needs until it reaches one.
//! - An executor of one thread is not shut down when it can no longer be
//!   reached (there are no cleaners): the program shuts it down. A task
//!   that fails in another thread is joined with the exception it threw,
//!   where `java` may make another of its class, with it as the cause.
//! - Virtual threads and the list of the threads
//!   (`Thread.getAllStackTraces`) are refused when the program runs.
//!
//! # Other languages
//!
//! A program of another language for the JVM brings the runtime of its
//! language as class files, which are translated with it. Programs in
//! Kotlin (compiled by `kotlinc` 2.1.0 and 2.3.0, with `kotlin-stdlib.jar`
//! among the classes) are tested against `java` in `tests/kotlin.rs`: data
//! classes, sealed classes and `when`, lambdas, inline and extension
//! functions, its collections and sequences, null checks, exceptions and
//! string templates. Two methods of that runtime read the trace of the
//! stack, of which there is none here, and are replaced (`subst`): the
//! message of the exception for a parameter that is null where none is
//! allowed names the parameter but not the method, and a coroutine does
//! not know its line (`DebugMetadataKt.getStackTraceElement` is `null`).
//!
//! # What is refused
//!
//! A class, a method or a field that neither the program, nor the
//! library, nor the JDK if one is given has is an error of [`import`]
//! that names it and the instruction that uses it:
//!
//! ```text
//! Main.main([Ljava/lang/String;)V at 9: java.lang.Math.pow(DD)D is not in the class library
//! ```
//!
//! So are native methods, and the bootstrap methods not listed above.
//! Without a JDK, the collections of `java.util` are absent. With or
//! without one: `Math.pow`, `exp`, `log` and the trigonometric functions
//! (their results in `java` are those of code of the machine; without a
//! JDK, `StrictMath` has none either), input (`System.in`), files,
//! threads on targets other than x86-64, AArch64, RISC-V 64, LoongArch64,
//! PowerPC64 (LE, and BE with ELFv2), s390x, MIPS64 and SPARC64 Linux
//! (the linking of the module refuses them), reflection, and `switch`
//! patterns over enum constants or primitive values
//! (`SwitchBootstraps.enumSwitch`).
//! Without a JDK, `String.format`, `split`, streams, regular
//! expressions and `Double.parseDouble` are absent too.
//! `Class.forName` is translated for a name that is a constant (the class
//! if the program, the library or the JDK has it, a
//! `ClassNotFoundException` if none has; without a JDK, a name in the
//! packages of one is refused, as nothing tells whether it has the
//! class) and refused for any other: no class is loaded while the
//! program runs.
//!
//! # Differences from a JVM
//!
//! - Memory: objects come from [`Options::heap_bytes`] bytes of static
//!   data, zeros that no file holds and whose pages the system gives as
//!   the program touches them. A garbage collector frees those the
//!   program cannot reach any more (a mark and sweep collector that does
//!   not move objects; the module `gc` describes it, the module `roots`
//!   how the generated code tells it what the frames refer to). The size
//!   of the heap is fixed: `maxMemory` and `totalMemory` are that size,
//!   `freeMemory` counts the pages no object is in.
//! - `OutOfMemoryError` is thrown, and can be caught, by the instructions
//!   that make objects and arrays (`new`, `newarray`, `anewarray`,
//!   `multianewarray`) when a collection did not free enough; it is one
//!   object made in advance, the same at every throw. Where the class
//!   library itself allocates (string concatenation, boxing, a
//!   `StringBuilder` that grows, the object of a lambda, the exceptions
//!   of the runtime) the program instead writes `Exception in thread
//!   "main" java.lang.OutOfMemoryError: Java heap space` and ends with
//!   status 1.
//! - References (`java.lang.ref`, see `gc`): a weak or phantom reference
//!   is cleared by the collection that finds its referent reachable no
//!   other way. A soft reference is cleared only when memory runs out:
//!   when an allocation finds none after a collection, the allocator
//!   collects once more clearing every soft reference whose referent is
//!   not strongly reachable, before an `OutOfMemoryError`; `System.gc()`
//!   keeps them (a JVM clears them as it sees fit, but before an
//!   `OutOfMemoryError` too). A reference the collector cleared is in its
//!   queue once the program calls `System.gc()`, `ReferenceQueue.poll`
//!   or `remove` (`WeakHashMap` polls its queue at each operation): the
//!   collector runs no Java code, and no thread hands them over as the
//!   `Reference Handler` of a JVM does. There are no finalizers and no
//!   `Cleaner` (refused).
//! - An uncaught exception is printed as `java` prints it, with its
//!   causes and the exceptions it suppressed (not those they suppressed
//!   in turn), but without the lines of the stack trace;
//!   `printStackTrace` likewise, and `getStackTrace` is an array of no
//!   elements.
//! - A recursion that is too deep ends the program: with the line
//!   `Exception in thread "main" java.lang.StackOverflowError` and status
//!   1 when the references its frames hold pass 15 MiB, with a fault of
//!   the system otherwise. The error cannot be caught.
//! - The `String[]` of `main` is empty.
//! - Strings are UTF-16, as in Java; output is always UTF-8, an unpaired
//!   surrogate being written as `?`. `System.out` is not buffered.
//! - A `Locale` changes nothing in the class library but the separators
//!   of formats: `toUpperCase(Locale)` is `toUpperCase()` (the constants
//!   of `Locale` name no language whose case differs), and
//!   `Locale.getDefault()` is `Locale.US`. A locale other than its
//!   constants (`new Locale("tr")`, `Locale.of`) is refused.
//! - The case and the classes of characters (`toUpperCase`,
//!   `Character.isLetter`, the digits of `Integer.parseInt`...) are known
//!   for ASCII only: on a character above U+007F these methods throw an
//!   `UnsupportedOperationException` rather than give a wrong answer.
//! - `Object.hashCode` and `System.identityHashCode` are derived from the
//!   address of the object: stable, but not the numbers of a JVM (which
//!   vary from run to run). So is the default `toString`.
//! - A `NullPointerException` has no message (the "helpful" messages of
//!   Java 14 name bytecode details).
//! - A program that starts no thread has one, the main one:
//!   `synchronized` only checks its operand, and an atomic operation is
//!   the load and the store it combines. One that starts threads is
//!   translated for them (see below).
//! - Class files are not verified (JVMS 4.10): code that `javac` would not
//!   produce is either refused or translated as written.

mod atomics;
mod bytecode;
mod bytes;
pub mod classfile;
mod descriptor;
mod emit;
mod gc;
mod indy;
pub mod jar;
pub mod jdk;
mod jimage;
mod library;
mod roots;
mod runtime;
mod subst;
mod threads;
mod translate;
mod world;

pub use classfile::{Class, parse_class};
pub use jar::{Jar, read_jar};
pub use jdk::Jdk;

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
    /// The bytes of the heap, at most [`MAX_HEAP_BYTES`]: the memory the
    /// objects alive at one moment may take. They are zeros no file
    /// holds, reserved when the program starts. 256 MiB unless set.
    pub heap_bytes: u64,
    /// Collects at every allocation, and checks every reference the
    /// collector follows: slow, for the tests of the collector, which
    /// then finds at once a reference that a frame failed to keep.
    pub gc_stress: bool,
    /// The byte order of the target the module is for: that of the
    /// values its data holds. Little-endian unless set.
    pub byte_order: ryvex_ir::ByteOrder,
    /// For the tests of the tests of the collector: a kind of reference
    /// it does not see, so that programs break.
    #[doc(hidden)]
    pub gc_fault: Option<GcFault>,
}

/// What the collector is made blind to, to check that the tests see it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcFault {
    /// The values of the operand stack and the temporaries of the library.
    Temporaries,
    /// The local variables.
    Locals,
    /// The exception a call returned, until it is stored or thrown again.
    Exception,
    /// The static fields.
    Statics,
    /// The elements of arrays.
    ArrayElements,
    /// The fields of objects.
    Fields,
}

/// The largest heap: 1 GiB. The code of x86-64 reaches data within 2 GiB.
pub const MAX_HEAP_BYTES: u64 = 1 << 30;

impl Default for Options {
    fn default() -> Options {
        Options { heap_bytes: 256 << 20, gc_stress: false, byte_order: ryvex_ir::ByteOrder::Little, gc_fault: None }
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
    import_with(classes, main_class, options, None)
}

/// [`import`], taking from `jdk` the classes of `java.base` that neither
/// the program nor the class library has: see [`jdk`] and the section
/// "The classes of the JDK" above.
///
/// The JDK is read only for a program the class library alone does not
/// run: any other gives the module [`import`] gives.
pub fn import_with(
    classes: &[Class],
    main_class: &str,
    options: &Options,
    jdk: Option<&Jdk>,
) -> Result<ryvex_ir::Module, Error> {
    if options.heap_bytes > MAX_HEAP_BYTES {
        let bytes = options.heap_bytes;
        return Err(Error::new(format!("a heap of {bytes} bytes is not supported (at most {MAX_HEAP_BYTES})")));
    }
    let alone = import_one(classes, main_class, options, None);
    let (Err(missing), Some(jdk)) = (&alone, jdk) else { return alone };
    if let Err(e) = jdk.usable() {
        return Err(Error::new(format!("{missing}\n  and no class of a JDK is used: {e}")));
    }
    import_one(classes, main_class, options, Some(jdk))
}

fn import_one(
    classes: &[Class],
    main_class: &str,
    options: &Options,
    jdk: Option<&Jdk>,
) -> Result<ryvex_ir::Module, Error> {
    match build(classes, main_class, options, jdk, false) {
        (_, true) => build(classes, main_class, options, jdk, true).0,
        (module, false) => module,
    }
}

/// Translates the program for one thread or for several; also tells
/// whether a module for one thread reached what needs several (see
/// `threads`), which is then the one to make.
fn build(
    classes: &[Class],
    main_class: &str,
    options: &Options,
    jdk: Option<&Jdk>,
    threads: bool,
) -> (Result<ryvex_ir::Module, Error>, bool) {
    let main_class = main_class.replace('.', "/");
    let w = match world::World::new(classes, options, jdk, threads) {
        Ok(w) => w,
        Err(e) => return (Err(e), false),
    };
    let ran = w.class(&main_class).and_then(|class| {
        w.request("main", move |w| runtime::main_fn(w, &class));
        w.run()
    });
    let wants = w.wants_threads.get();
    if let Err(e) = ran {
        return (Err(e), wants);
    }
    let module = w.finish().and_then(|module| {
        ryvex_ir::verify::module(&module)
            .map_err(|e| Error::new(format!("ryvex-jvm built a module that is not valid: {e}")))?;
        Ok(module)
    });
    (module, wants)
}
