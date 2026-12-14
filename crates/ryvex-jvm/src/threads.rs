//! Threads: what a program that starts threads is translated with.
//!
//! A program is first translated for one thread. When that translation
//! reaches what starts a thread or waits for one (`Thread.start`,
//! `Object.wait`, `Thread.sleep`...), the program is translated again,
//! for several (`World::threads`); the module then calls the functions of
//! `ryvex_codegen::threads`, which only the backends of x86-64, AArch64,
//! RISC-V 64, LoongArch64, PowerPC64, s390x, MIPS64 and SPARC64 Linux
//! have: there are no threads elsewhere. A program that starts no thread
//! gets the module it had before threads were supported.
//!
//! # The threads
//!
//! Each thread of Java is a thread of Linux, made with `clone` (there is
//! no C library): one mapping holds a guard page, its stack of 8 MiB, its
//! stack of roots (see `roots`) and its block, which describes it and
//! which is its thread pointer (`fs` on x86-64, `tpidr_el0` on AArch64,
//! `tp` on RISC-V and LoongArch, `r13` on PowerPC64, `a0` and `a1` on
//! s390x, `UserLocal` on MIPS64, `%g7` on SPARC64).
//! The main thread has a block in the data of the module, set as its
//! thread pointer by `main`. The blocks of the threads alive are linked
//! from `jvm.threads`; that of a thread that has ended is used again by
//! the next one, once the system has cleared its word `CTID` (it then no
//! longer runs on its stack). A thread waits with `futex`.
//!
//! What a thread has of its own: its block (the top of its roots, its
//! `Thread`), its stack of roots, and the values of the `ThreadLocal`s,
//! in an array of keys and values that its `Thread` holds (`$locals`),
//! each key held by a `WeakReference`, so that the value of a
//! `ThreadLocal` the program no longer reaches goes too.
//!
//! The collector clears the weak references while the other threads are
//! stopped; the references it cleared are given to their queues by the
//! thread that next calls `System.gc()` or polls a queue (see `gc`).
//! The exception being thrown is a result of the functions of the
//! translation (see `emit`), never a global.
//!
//! A thread ends when its `run` returns; an exception that `run` leaves
//! is given to the handler of the thread if there is one, and is printed
//! otherwise, as `java` does (`Exception in thread "Thread-0" ...`): the
//! program goes on. It ends when `main` has returned and every thread
//! that is not a daemon has ended, or at `System.exit`.
//!
//! # The collector
//!
//! The allocator and the collector are those of one thread, behind a
//! lock, the heap lock, which also guards the list of the threads. The
//! collector runs in the thread that allocates, with the lock: it stops
//! the world, waiting for every other thread to be at a safepoint, then
//! marks from the roots of every thread and the static ones, and lets the
//! threads go on. A thread is at a safepoint while it waits (for a lock,
//! a monitor, a notification, the end of a sleep: its state says so) and
//! when it polls: at the branches back of the bytecode, it reads whether
//! a collection asks it to stop, and stops there. Each of these places is
//! a call that may collect, before which a function has written its roots
//! (see `roots`).
//!
//! # Monitors
//!
//! The monitor of an object lives in a table beside the heap, not in the
//! object: a record (owner, count, the threads that wait to enter, those
//! that `wait`) made when the object is first locked and given back when
//! no thread holds or waits for it, found by the address of the object
//! (objects do not move). The table has a lock of its own, held for a few
//! instructions. A monitor that is free is taken at once; otherwise the
//! thread joins the queue and sleeps until the one that leaves gives it
//! the monitor. `wait` releases it and joins the queue of the waiters,
//! from which `notify` moves the first to the queue to enter.
//!
//! # Memory
//!
//! A `volatile` field, the access modes of `VarHandle`s and `Unsafe` and
//! the atomic classes are the operations of `ryvex_codegen::threads`,
//! sequentially consistent (with the barriers of the weaker orders of
//! AArch64, RISC-V, LoongArch, POWER and MIPS, the serialization of s390x
//! after a store, and the `membar` of SPARC); so are monitors and the start and end of threads. The
//! fields a constructor writes are published (a barrier between stores)
//! before its object can be seen by another thread, for the classes with
//! final fields.

use crate::emit::{Fb, V};
use crate::runtime::{Helper, java, plain};
use crate::world::*;
use ryvex_ir::{Data, Inst, Linkage, Reloc, RelocForm, Type};

use Type::{I8, I32, I64, Ptr};

/// The block of a thread.
const SELF: i32 = 0;
/// The end of the roots in use (the cell `roots` writes).
pub(crate) const TOP: i32 = 8;
/// The start of the stack of roots.
pub(crate) const ROOTS: i32 = 16;
/// An `i32`: 0 while the thread runs, 1 while it is at a safepoint.
const STATE: i32 = 24;
/// An `i32`: the permit of `park`.
const PARK: i32 = 28;
/// Its `Thread`, null for the main thread until it is asked for.
const JTHREAD: i32 = 32;
/// The next block of the list of the threads alive.
const NEXT: i32 = 40;
/// An `i32` the system clears when the thread has ended.
const CTID: i32 = 48;
/// An `i32`: whether the thread is a daemon.
const DAEMON: i32 = 52;
/// The start of its mapping.
const MAP: i32 = 56;
/// The next thread in the queue of a monitor.
const QNEXT: i32 = 64;
/// An `i32`: set when the monitor it waits for is given to it.
const GRANTED: i32 = 72;
/// An `i32`: the queue of a monitor it is in: 0 none, 1 the waiters, 2
/// those that enter.
const QUEUE: i32 = 76;
/// The count of the monitor it waits for, given back with it.
const SAVED: i32 = 80;
/// An `i32` that counts the times the thread was woken: the futex it
/// sleeps on.
const EVENT: i32 = 88;
/// The next free block.
const FREE_NEXT: i32 = 96;
/// The record of the monitor it waits in.
const WAITING: i32 = 104;
const BLOCK_BYTES: u64 = 128;

/// The mapping of a thread: a guard, the stack, the roots, the block.
const GUARD: i64 = 64 << 10;
const STACK: i64 = 8 << 20;
const MAPPING: i64 = GUARD + STACK + crate::gc::ROOT_BYTES as i64 + 4096;

/// The globals, `jvm.threads`.
const GLOBALS: &str = "jvm.threads";
const MAIN_BLOCK: &str = "jvm.thread.main_block";
/// The first block of the list of the threads alive.
const HEAD: i32 = 0;
/// `i32`s: the heap lock; whether a collection asks the threads to stop;
/// the threads alive that are not daemons.
const HEAP_LOCK: i32 = 8;
const STOP: i32 = 12;
const NONDAEMON: i32 = 16;
/// An `i32`: the lock of the table of monitors.
const MON_LOCK: i32 = 20;
/// The free blocks.
const FREE: i32 = 24;
/// An `i32` counting the ends of class initializations, which the
/// threads that wait for one sleep on.
const INIT_SEQ: i32 = 32;
/// An `i32` that numbers the threads without a name (`Thread-0`...).
const NUMBERS: i32 = 36;
/// The next identifier of a thread.
const TIDS: i32 = 40;
/// The free records of monitors, and the first never used.
const MON_FREE: i32 = 48;
const MON_FRESH: i32 = 56;
const GLOBAL_BYTES: usize = 64;

/// The table of monitors: buckets, then records.
const MONITORS: &str = "jvm.monitors";
const BUCKETS: i64 = 1024;
const RECORDS: i64 = 4096;
const RECORD: i64 = 64;
// The fields of a record.
const OBJ: i32 = 0;
const OWNER: i32 = 8;
const COUNT: i32 = 16;
const EHEAD: i32 = 24;
const ETAIL: i32 = 32;
const WHEAD: i32 = 40;
const WTAIL: i32 = 48;
const RNEXT: i32 = 56;

const FUTEX_WAIT: i64 = 128;
const FUTEX_WAKE: i64 = 129;

const THREAD: &str = "java/lang/Thread";
const HOLDER: &str = "java/lang/Thread$FieldHolder";

/// The functions that may stop the thread for a collection, beside the
/// allocator.
pub(crate) const SAFEPOINTS: [&str; 3] = ["jvm.gc.poll", "jvm.gc.block", "jvm.gc.lock"];

pub(crate) const HELPERS: &[Helper] = &[
    plain("gc.safe", &[], None, safe),
    plain("gc.unsafe", &[], None, unsafe_),
    plain("gc.poll", &[], None, |f| {
        f.h("gc.safe", &[]);
        f.h("gc.unsafe", &[]);
        f.ret_void()
    }),
    plain("gc.block", &[Ptr, I32, I64], None, block),
    plain("gc.lock", &[], None, heap_lock),
    plain("gc.unlock", &[], None, |f| {
        unlock(f, f.addr(GLOBALS).offset(HEAP_LOCK as i64));
        f.ret_void()
    }),
    plain("gc.stop", &[], None, stop_world),
    plain("gc.resume", &[], None, |f| {
        let g = f.addr(GLOBALS);
        store(f, 4, g.offset(STOP as i64), f.i64(0));
        futex(f, g.offset(STOP as i64), FUTEX_WAKE, f.i64(i32::MAX as i64), f.null());
        f.ret_void()
    }),
    plain("thread.mlock", &[], None, |f| {
        lock(f, f.addr(GLOBALS).offset(MON_LOCK as i64));
        f.ret_void()
    }),
    plain("thread.munlock", &[], None, |f| {
        unlock(f, f.addr(GLOBALS).offset(MON_LOCK as i64));
        f.ret_void()
    }),
    plain("thread.start", &[Ptr], None, start),
    plain("thread.entry", &[Ptr], None, entry),
    java("thread.run", &[Ptr], None, |f| {
        f.vcall(THREAD, "run", "()V", &[f.param(0)]);
        f.ret_void()
    }),
    java("thread.uncaught", &[Ptr, Ptr], None, uncaught),
    plain("thread.finish", &[Ptr], None, finish),
    plain("thread.exit", &[Ptr], None, exit),
    plain("thread.make_main", &[], Some(Ptr), crate::subst::main_thread),
    plain("thread.current", &[], Some(Ptr), |f| {
        let me = tp(f);
        let t = me.load(Ptr, JTHREAD);
        f.if_(t.ne(0), || f.ret(t));
        // The main thread, made when it is first asked for.
        let t = f.h("thread.make_main", &[]);
        let me = tp(f);
        me.store(JTHREAD, t);
        let (native, _) = f.field_at(THREAD, "$native");
        store(f, 8, t.offset(native as i64), me.bitcast(I64));
        f.ret(t)
    }),
    plain("thread.await", &[], None, await_all),
    plain("thread.signal", &[Ptr], None, |f| {
        let b = f.param(0);
        rmw(f, "add", 4, b.offset(EVENT as i64), f.i64(1));
        futex(f, b.offset(EVENT as i64), FUTEX_WAKE, f.i64(1), f.null());
        f.ret_void()
    }),
    plain("thread.park", &[I32, I64], None, park),
    plain("thread.unpark", &[Ptr], None, |f| {
        let b = native_block(f, f.param(0));
        f.if_(b.ne(0), || {
            store(f, 4, b.offset(PARK as i64), f.i64(1));
            f.h("thread.signal", &[b]);
        });
        f.ret_void()
    }),
    plain("thread.interrupt", &[Ptr], None, |f| {
        let b = native_block(f, f.param(0));
        f.if_(b.ne(0), || {
            store(f, 4, b.offset(PARK as i64), f.i64(1));
            f.h("thread.signal", &[b]);
        });
        f.ret_void()
    }),
    java("thread.sleep", &[I64], None, sleep),
    plain("thread.now", &[], Some(I64), |f| f.ret(now(f))),
    plain("thread.fatal", &[Ptr, I64], None, |f| {
        f.sys_write(f.i32(2), f.param(0), f.param(1));
        f.sys_exit(f.i32(70));
        f.trap()
    }),
    plain("monitor.find", &[Ptr, I32], Some(Ptr), find),
    plain("monitor.handoff", &[Ptr], None, handoff),
    plain("monitor.enter", &[Ptr], None, enter),
    java("monitor.exit", &[Ptr], None, exit_monitor),
    java("monitor.wait", &[Ptr, I64], None, wait),
    java("monitor.notify", &[Ptr, I32], None, notify),
    plain("monitor.holds", &[Ptr], Some(I32), |f| {
        f.h("thread.mlock", &[]);
        let r = f.h("monitor.find", &[f.param(0), f.i32(0)]);
        let holds = f.var(I32);
        f.if_(r.ne(0), || holds.set(r.load(Ptr, OWNER).eq(tp(f)).zext(I32)));
        f.h("thread.munlock", &[]);
        f.ret(holds.get())
    }),
    plain("thread.init_wait", &[Ptr], None, init_wait),
    plain("thread.init_done", &[Ptr, I32], None, |f| {
        let g = f.addr(GLOBALS);
        store(f, 1, f.param(0), f.param(1).zext(I64));
        rmw(f, "add", 4, g.offset(INIT_SEQ as i64), f.i64(1));
        futex(f, g.offset(INIT_SEQ as i64), FUTEX_WAKE, f.i64(i32::MAX as i64), f.null());
        f.ret_void()
    }),
];

/// Calls a function of `ryvex_codegen::threads`: the operands are 64-bit.
pub(crate) fn call<'a>(f: &'a Fb<'a>, name: &str, args: &[V<'a>], ret: Option<Type>) -> V<'a> {
    let args = args
        .iter()
        .map(|a| match a.ty() {
            I8 | Type::I16 | I32 => a.zext(I64).v,
            _ => a.v,
        })
        .collect();
    f.wrap(f.push(Inst::Call(name.into(), args, false), ret))
}

/// The thread pointer: the block of the running thread.
pub(crate) fn tp<'a>(f: &'a Fb<'a>) -> V<'a> {
    call(f, "__ryvex_thread_self", &[], Some(Ptr))
}

/// Loads `size` bytes at `at`, as an `i64`.
pub(crate) fn load<'a>(f: &'a Fb<'a>, size: u32, at: V<'a>) -> V<'a> {
    call(f, &format!("__ryvex_atomic_load_{size}"), &[at], Some(I64))
}

pub(crate) fn store<'a>(f: &'a Fb<'a>, size: u32, at: V<'a>, v: V<'a>) {
    call(f, &format!("__ryvex_atomic_store_{size}"), &[at, v], None);
}

/// `swap` or `add`: gives the old value, as an `i64`.
pub(crate) fn rmw<'a>(f: &'a Fb<'a>, op: &str, size: u32, at: V<'a>, v: V<'a>) -> V<'a> {
    call(f, &format!("__ryvex_atomic_{op}_{size}"), &[at, v], Some(I64))
}

/// Compare and swap: gives the old value, as an `i64`.
pub(crate) fn cas<'a>(f: &'a Fb<'a>, size: u32, at: V<'a>, expected: V<'a>, new: V<'a>) -> V<'a> {
    call(f, &format!("__ryvex_atomic_cas_{size}"), &[at, expected, new], Some(I64))
}

pub(crate) fn fence(f: &Fb<'_>) {
    call(f, "__ryvex_atomic_fence", &[], None);
}

/// The barrier after the stores of a constructor.
pub(crate) fn publish(f: &Fb<'_>) {
    call(f, "__ryvex_thread_publish", &[], None);
}

fn futex<'a>(f: &'a Fb<'a>, at: V<'a>, op: i64, value: V<'a>, timeout: V<'a>) -> V<'a> {
    call(f, "__ryvex_thread_futex", &[at, f.i64(op), value, timeout], Some(I64))
}

/// The monotonic clock, in nanoseconds.
fn now<'a>(f: &'a Fb<'a>) -> V<'a> {
    let time = f.slot(16, 8);
    f.push(Inst::Sys(ryvex_ir::SysOp::Clock, vec![f.i32(1).v, time.v]), Some(I64));
    time.load(I64, 0) * 1_000_000_000 + time.load(I64, 8)
}

/// Ends the program with a message.
fn fatal(f: &Fb<'_>, text: &str) {
    let line = format!("ryvex-jvm: {text}\n");
    f.h("thread.fatal", &[f.addr(f.w.bytes(line.as_bytes())), f.i64(line.len() as i64)]);
}

/// The block of a `Thread`, null when it is not alive.
fn native_block<'a>(f: &'a Fb<'a>, thread: V<'a>) -> V<'a> {
    let (offset, _) = f.field_at(THREAD, "$native");
    load(f, 8, thread.offset(offset as i64)).bitcast(Ptr)
}

/// The data of the threads: made with the first function that needs it.
pub(crate) fn globals(w: &World<'_>) {
    if w.has_data(GLOBALS) {
        return;
    }
    let order = w.order();
    let mut bytes = vec![0; GLOBAL_BYTES];
    crate::bytes::put_u64(order, &mut bytes, TIDS as usize, 4);
    w.add_data(Data {
        name: GLOBALS.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes,
        zeros: 0,
        section: None,
        relocs: vec![Reloc { offset: HEAD as u32, symbol: MAIN_BLOCK.into(), addend: 0, form: RelocForm::Abs64 }],
    });
    let reloc = |offset: i32, symbol: &str| Reloc {
        offset: offset as u32,
        symbol: symbol.into(),
        addend: 0,
        form: RelocForm::Abs64,
    };
    w.add_data(Data {
        name: MAIN_BLOCK.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 64,
        bytes: vec![0; BLOCK_BYTES as usize],
        zeros: 0,
        section: None,
        relocs: vec![reloc(SELF, MAIN_BLOCK), reloc(TOP, crate::roots::ROOTS), reloc(ROOTS, crate::roots::ROOTS)],
    });
    w.add_data(Data {
        name: MONITORS.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes: vec![],
        zeros: (BUCKETS * 8 + RECORDS * RECORD) as u64,
        section: None,
        relocs: vec![],
    });
}

/// Makes the running thread the main one: the first thing `main` does.
pub(crate) fn set_main(f: &Fb<'_>) {
    globals(f.w);
    call(f, "__ryvex_thread_set_self", &[f.addr(MAIN_BLOCK)], Some(I64));
}

/// Takes a lock of three states (0 free, 1 taken, 2 taken with waiters),
/// waiting without being at a safepoint: only for the locks held for a
/// few instructions.
fn lock<'a>(f: &'a Fb<'a>, m: V<'a>) {
    f.if_(cas(f, 4, m, f.i64(0), f.i64(1)).eq(0), || f.ret_void());
    let c = f.var_of(rmw(f, "swap", 4, m, f.i64(2)));
    f.while_(
        || c.get().ne(0),
        || {
            futex(f, m, FUTEX_WAIT, f.i64(2), f.null());
            c.set(rmw(f, "swap", 4, m, f.i64(2)));
        },
    );
}

fn unlock<'a>(f: &'a Fb<'a>, m: V<'a>) {
    f.if_(rmw(f, "add", 4, m, f.i64(-1)).ne(1), || {
        store(f, 4, m, f.i64(0));
        futex(f, m, FUTEX_WAKE, f.i64(1), f.null());
    });
}

/// `jvm.gc.lock`: takes the heap lock, at a safepoint while it waits.
fn heap_lock(f: &Fb) {
    globals(f.w);
    let m = f.addr(GLOBALS).offset(HEAP_LOCK as i64);
    f.if_(cas(f, 4, m, f.i64(0), f.i64(1)).eq(0), || f.ret_void());
    f.h("gc.safe", &[]);
    let c = f.var_of(rmw(f, "swap", 4, m, f.i64(2)));
    f.while_(
        || c.get().ne(0),
        || {
            futex(f, m, FUTEX_WAIT, f.i64(2), f.null());
            c.set(rmw(f, "swap", 4, m, f.i64(2)));
        },
    );
    f.h("gc.unsafe", &[]);
    f.ret_void()
}

/// `jvm.gc.safe`: the thread is at a safepoint from here on; a
/// collection that waits for it is told.
fn safe(f: &Fb) {
    globals(f.w);
    let state = tp(f).offset(STATE as i64);
    store(f, 4, state, f.i64(1));
    f.if_(load(f, 4, f.addr(GLOBALS).offset(STOP as i64)).ne(0), || {
        futex(f, state, FUTEX_WAKE, f.i64(1), f.null());
    });
    f.ret_void()
}

/// `jvm.gc.unsafe`: the thread runs again, once no collection is going
/// on.
fn unsafe_(f: &Fb) {
    globals(f.w);
    let state = tp(f).offset(STATE as i64);
    let stop = f.addr(GLOBALS).offset(STOP as i64);
    f.loop_(|| {
        store(f, 4, state, f.i64(0));
        f.if_(load(f, 4, stop).eq(0), || f.break_());
        store(f, 4, state, f.i64(1));
        futex(f, state, FUTEX_WAKE, f.i64(1), f.null());
        futex(f, stop, FUTEX_WAIT, f.i64(1), f.null());
    });
    f.ret_void()
}

/// `jvm.gc.block(addr, value, nanos)`: at a safepoint, sleeps while the
/// `i32` at `addr` is `value`, at most `nanos` if it is not negative.
fn block(f: &Fb) {
    let (at, value, nanos) = (f.param(0), f.param(1), f.param(2));
    f.h("gc.safe", &[]);
    let time = f.slot(16, 8);
    let timeout = f.var_of(f.null());
    f.if_(nanos.sge(0), || {
        time.store(0, nanos.sdiv(1_000_000_000));
        time.store(8, nanos.srem(1_000_000_000));
        timeout.set(time);
    });
    futex(f, at, FUTEX_WAIT, value, timeout.get());
    f.h("gc.unsafe", &[]);
    f.ret_void()
}

/// `jvm.gc.stop`: with the heap lock, waits until every other thread is
/// at a safepoint; they stay there until `jvm.gc.resume`.
fn stop_world(f: &Fb) {
    let g = f.addr(GLOBALS);
    let me = tp(f);
    store(f, 4, g.offset(STOP as i64), f.i64(1));
    let b = f.var_of(g.load(Ptr, HEAD));
    f.while_(
        || b.get().ne(0),
        || {
            let state = b.get().offset(STATE as i64);
            f.if_(b.get().ne(me), || {
                f.while_(
                    || load(f, 4, state).eq(0),
                    || {
                        futex(f, state, FUTEX_WAIT, f.i64(0), f.null());
                    },
                );
            });
            b.set(b.get().load(Ptr, NEXT));
        },
    );
    f.ret_void()
}

/// The roots of the threads, for the collector: their stacks of roots
/// and their `Thread`s.
pub(crate) fn mark_threads(f: &Fb<'_>) {
    let b = f.var_of(f.addr(GLOBALS).load(Ptr, HEAD));
    f.while_(
        || b.get().ne(0),
        || {
            let at = f.var_of(b.get().load(Ptr, ROOTS));
            let top = b.get().load(Ptr, TOP);
            f.while_(
                || at.get().bitcast(I64).ult(top.bitcast(I64)),
                || {
                    f.h("gc.root", &[at.get().load(Ptr, 0)]);
                    at.set(at.get().offset(8));
                },
            );
            f.h("gc.mark", &[b.get().load(Ptr, JTHREAD)]);
            b.set(b.get().load(Ptr, NEXT));
        },
    );
}

/// `jvm.thread.start(thread)`: starts a thread of the system for a
/// `Thread`, whose `run` it runs.
fn start(f: &Fb) {
    let t = f.param(0);
    let g = f.addr(GLOBALS);
    f.h("gc.lock", &[]);
    // A free block whose thread has ended, or a new mapping.
    let b = f.var_of(f.null());
    let prev = f.var_of(g.offset(FREE as i64));
    f.while_(
        || prev.get().load(Ptr, 0).ne(0),
        || {
            let c = prev.get().load(Ptr, 0);
            f.if_(load(f, 4, c.offset(CTID as i64)).eq(0), || {
                prev.get().store(0, c.load(Ptr, FREE_NEXT));
                b.set(c);
                f.break_();
            });
            prev.set(c.offset(FREE_NEXT as i64));
        },
    );
    f.if_(b.get().eq(0), || {
        let m = call(f, "__ryvex_thread_map", &[f.i64(MAPPING)], Some(I64));
        f.if_(m.slt(0), || fatal(f, "no memory for the stack of a new thread"));
        let m = m.bitcast(Ptr);
        call(f, "__ryvex_thread_protect", &[m, f.i64(GUARD), f.i64(0)], Some(I64));
        let block = m.offset(MAPPING - 4096);
        block.store(MAP, m);
        b.set(block);
    });
    let b = b.get();
    let map = b.load(Ptr, MAP);
    let i = f.var_of(f.i64(8));
    f.while_(
        || i.get().slt(BLOCK_BYTES as i64),
        || {
            f.if_(i.get().ne(MAP as i64), || b.offset(i.get()).store(0, f.i64(0)));
            i.add(8);
        },
    );
    b.store(SELF, b);
    let stack_top = map.offset(GUARD + STACK);
    b.store(ROOTS, stack_top);
    b.store(TOP, stack_top);
    b.store(STATE, f.i32(1));
    b.store(JTHREAD, t);
    b.store(CTID, f.i32(1));
    let holder = f.get(t, THREAD, "holder");
    let daemon = f.get(holder, HOLDER, "daemon").zext(I32);
    b.store(DAEMON, daemon);
    b.store(NEXT, g.load(Ptr, HEAD));
    g.store(HEAD, b);
    f.if_(daemon.eq(0), || {
        rmw(f, "add", 4, g.offset(NONDAEMON as i64), f.i64(1));
    });
    let (native, _) = f.field_at(THREAD, "$native");
    store(f, 8, t.offset(native as i64), b.bitcast(I64));
    f.h("gc.unlock", &[]);
    let entry = f.addr(f.w.helper("thread.entry"));
    let r = call(f, "__ryvex_thread_spawn", &[stack_top, entry, b, b, b.offset(CTID as i64)], Some(I64));
    f.if_(r.slt(0), || fatal(f, "the system refused a new thread"));
    f.ret_void()
}

/// `jvm.thread.entry(block)`: the start of a new thread.
fn entry(f: &Fb) {
    let b = f.param(0);
    f.h("gc.unsafe", &[]);
    let t = b.load(Ptr, JTHREAD);
    let (_, e) = f.try_call(&f.w.helper("thread.run"), &[t], None);
    f.if_(e.ne(0), || {
        f.try_call(&f.w.helper("thread.uncaught"), &[t, e], None);
    });
    f.h("thread.finish", &[t]);
    f.h("thread.exit", &[b]);
    f.ret_void()
}

/// `jvm.thread.uncaught(thread, exception)`: what `run` left, given to the
/// handler of the thread, or of all threads, or printed as `java` does.
fn uncaught(f: &Fb) {
    let (t, e) = (f.param(0), f.param(1));
    let handler = f.var_of(f.get(t, THREAD, "uncaughtExceptionHandler"));
    f.if_(handler.get().eq(0), || {
        handler.set(f.get_static(THREAD, "defaultUncaughtExceptionHandler", Ptr));
    });
    const HANDLER: &str = "java/lang/Thread$UncaughtExceptionHandler";
    f.if_(handler.get().ne(0), || {
        let desc = "(Ljava/lang/Thread;Ljava/lang/Throwable;)V";
        f.icall(HANDLER, "uncaughtException", desc, &[handler.get(), t, e]);
        f.ret_void()
    });
    f.write_text(2, "Exception in thread \"");
    let name = f.get(t, THREAD, "name");
    f.h("write_chars", &[f.i32(2), f.str_data(name), f.str_len(name), f.i32(0)]);
    f.write_text(2, "\" ");
    f.h("trace", &[e]);
    f.ret_void()
}

/// `jvm.thread.finish(thread)`: the thread has ended: `join` and
/// `isAlive` are told.
fn finish(f: &Fb) {
    let t = f.param(0);
    f.h("monitor.enter", &[t]);
    let holder = f.get(t, THREAD, "holder");
    let (status, _) = f.field_at(HOLDER, "threadStatus");
    store(f, 4, holder.offset(status as i64), f.i64(2));
    let (eetop, _) = f.field_at(THREAD, "eetop");
    store(f, 8, t.offset(eetop as i64), f.i64(0));
    f.try_call(&f.w.helper("monitor.notify"), &[t, f.i32(1)], None);
    f.try_call(&f.w.helper("monitor.exit"), &[t], None);
    f.ret_void()
}

/// `jvm.thread.exit(block)`: takes the thread out of the list; its block
/// is free once the system has ended it.
fn exit(f: &Fb) {
    let b = f.param(0);
    let g = f.addr(GLOBALS);
    f.h("gc.lock", &[]);
    let prev = f.var_of(g.offset(HEAD as i64));
    f.while_(|| prev.get().load(Ptr, 0).ne(b), || prev.set(prev.get().load(Ptr, 0).offset(NEXT as i64)));
    prev.get().store(0, b.load(Ptr, NEXT));
    let t = b.load(Ptr, JTHREAD);
    let (native, _) = f.field_at(THREAD, "$native");
    store(f, 8, t.offset(native as i64), f.i64(0));
    b.store(JTHREAD, f.null());
    f.if_(b.load(I32, DAEMON).eq(0), || {
        rmw(f, "add", 4, g.offset(NONDAEMON as i64), f.i64(-1));
        futex(f, g.offset(NONDAEMON as i64), FUTEX_WAKE, f.i64(i32::MAX as i64), f.null());
    });
    b.store(FREE_NEXT, g.load(Ptr, FREE));
    g.store(FREE, b);
    f.h("gc.unlock", &[]);
    f.ret_void()
}

/// `jvm.thread.await`: at the end of `main`, the main thread has ended
/// and waits for the threads that are not daemons.
fn await_all(f: &Fb) {
    let t = tp(f).load(Ptr, JTHREAD);
    f.if_(t.ne(0), || {
        f.h("thread.finish", &[t]);
    });
    let count = f.addr(GLOBALS).offset(NONDAEMON as i64);
    f.loop_(|| {
        let n = load(f, 4, count);
        f.if_(n.eq(0), || f.break_());
        f.h("gc.block", &[count, n.int(), f.i64(-1)]);
    });
    f.ret_void()
}

/// Whether the `Thread` of the running thread is interrupted; clears it
/// if `clear`.
fn interrupted<'a>(f: &'a Fb<'a>, clear: bool) -> V<'a> {
    let t = tp(f).load(Ptr, JTHREAD);
    let result = f.var(I32);
    f.if_(t.ne(0), || {
        let (offset, _) = f.field_at(THREAD, "interrupted");
        let at = t.offset(offset as i64);
        result.set(load(f, 1, at).int());
        if clear {
            f.if_(result.get().ne(0), || store(f, 1, at, f.i64(0)));
        }
    });
    result.get()
}

/// `jvm.thread.park(absolute, time)`: `Unsafe.park`: returns at once
/// if the permit is there (it is used) or the thread is interrupted;
/// else sleeps until `unpark`, an interruption, the time (nanoseconds
/// from now, or the milliseconds since 1970 when `absolute`, none for
/// 0), or for no reason.
fn park(f: &Fb) {
    let (absolute, time) = (f.param(0), f.param(1));
    let me = tp(f);
    let permit = me.offset(PARK as i64);
    f.if_(rmw(f, "swap", 4, permit, f.i64(0)).ne(0), || f.ret_void());
    f.if_(interrupted(f, false).ne(0), || f.ret_void());
    let nanos = f.var_of(f.i64(-1));
    f.if_else(
        absolute.ne(0),
        || {
            let wall = f.slot(16, 8);
            f.push(Inst::Sys(ryvex_ir::SysOp::Clock, vec![f.i32(0).v, wall.v]), Some(I64));
            let ms = wall.load(I64, 0) * 1000 + wall.load(I64, 8).sdiv(1_000_000);
            f.if_(time.sle(ms), || f.ret_void());
            nanos.set((time - ms) * 1_000_000);
        },
        || {
            f.if_(time.sgt(0), || nanos.set(time));
        },
    );
    let seq = load(f, 4, me.offset(EVENT as i64));
    f.if_(rmw(f, "swap", 4, permit, f.i64(0)).ne(0), || f.ret_void());
    f.h("gc.block", &[me.offset(EVENT as i64), seq.int(), nanos.get()]);
    rmw(f, "swap", 4, tp(f).offset(PARK as i64), f.i64(0));
    f.ret_void()
}

/// `jvm.thread.sleep(nanos)`: `Thread.sleep`.
fn sleep(f: &Fb) {
    let nanos = f.param(0);
    let end = now(f) + nanos;
    f.loop_(|| {
        let me = tp(f);
        let seq = load(f, 4, me.offset(EVENT as i64));
        f.if_(interrupted(f, true).ne(0), || f.throw_new("java/lang/InterruptedException", f.lit("sleep interrupted")));
        let left = end - now(f);
        f.if_(left.sle(0), || f.break_());
        f.h("gc.block", &[me.offset(EVENT as i64), seq.int(), left]);
    });
    f.ret_void()
}

/// `jvm.monitor.find(object, create)`: the record of the monitor of an
/// object, null if it has none and `create` is 0; with the lock of the
/// table.
fn find(f: &Fb) {
    let (object, create) = (f.param(0), f.param(1));
    let table = f.addr(MONITORS);
    let bucket = table.offset((object.bitcast(I64).lshr(4) & (BUCKETS - 1)) << 3);
    let r = f.var_of(bucket.load(Ptr, 0));
    f.while_(
        || r.get().ne(0),
        || {
            f.if_(r.get().load(Ptr, OBJ).eq(object), || f.ret(r.get()));
            r.set(r.get().load(Ptr, RNEXT));
        },
    );
    f.if_(create.eq(0), || f.ret(f.null()));
    let g = f.addr(GLOBALS);
    let free = g.load(Ptr, MON_FREE);
    f.if_else(
        free.ne(0),
        || {
            g.store(MON_FREE, free.load(Ptr, RNEXT));
            r.set(free);
        },
        || {
            let fresh = g.load(I64, MON_FRESH);
            f.if_(fresh.sge(RECORDS), || fatal(f, "too many monitors held or waited for at once"));
            g.store(MON_FRESH, fresh + 1);
            r.set(table.offset(fresh * RECORD + BUCKETS * 8));
        },
    );
    let r = r.get();
    for field in [OWNER, COUNT, EHEAD, ETAIL, WHEAD, WTAIL] {
        r.store(field, f.i64(0));
    }
    r.store(OBJ, object);
    r.store(RNEXT, bucket.load(Ptr, 0));
    bucket.store(0, r);
    f.ret(r)
}

/// `jvm.monitor.handoff(record)`: the owner leaves the monitor: it goes
/// to the first thread that waits to enter, or is free; a record that no
/// thread needs is given back. With the lock of the table.
fn handoff(f: &Fb) {
    let r = f.param(0);
    let n = r.load(Ptr, EHEAD);
    f.if_(n.ne(0), || {
        let next = n.load(Ptr, QNEXT);
        r.store(EHEAD, next);
        f.if_(next.eq(0), || r.store(ETAIL, f.null()));
        n.store(QNEXT, f.null());
        n.store(QUEUE, f.i32(0));
        r.store(OWNER, n);
        r.store(COUNT, n.load(I64, SAVED));
        store(f, 4, n.offset(GRANTED as i64), f.i64(1));
        f.h("thread.signal", &[n]);
        f.ret_void()
    });
    r.store(OWNER, f.null());
    r.store(COUNT, f.i64(0));
    f.if_(r.load(Ptr, WHEAD).ne(0), || f.ret_void());
    // Out of its bucket, into the free records.
    let object = r.load(Ptr, OBJ);
    let prev = f.var_of(f.addr(MONITORS).offset((object.bitcast(I64).lshr(4) & (BUCKETS - 1)) << 3));
    f.while_(|| prev.get().load(Ptr, 0).ne(r), || prev.set(prev.get().load(Ptr, 0).offset(RNEXT as i64)));
    prev.get().store(0, r.load(Ptr, RNEXT));
    let g = f.addr(GLOBALS);
    r.store(OBJ, f.null());
    r.store(RNEXT, g.load(Ptr, MON_FREE));
    g.store(MON_FREE, r);
    f.ret_void()
}

/// Puts the thread `b` at the end of the queue at `head` of a record.
fn enqueue<'a>(r: V<'a>, head: i32, tail: i32, b: V<'a>) {
    let f = r.f;
    b.store(QNEXT, f.null());
    let last = r.load(Ptr, tail);
    f.if_else(last.eq(0), || r.store(head, b), || last.store(QNEXT, b));
    r.store(tail, b);
}

/// Sleeps at a safepoint until the monitor is given to the thread.
fn until_granted(f: &Fb<'_>) {
    f.loop_(|| {
        let me = tp(f);
        let seq = load(f, 4, me.offset(EVENT as i64));
        f.if_(load(f, 4, me.offset(GRANTED as i64)).ne(0), || f.break_());
        f.h("gc.block", &[me.offset(EVENT as i64), seq.int(), f.i64(-1)]);
    });
}

/// `jvm.monitor.enter(object)`: `monitorenter`, the object not null.
fn enter(f: &Fb) {
    let object = f.param(0);
    let me = tp(f);
    f.h("thread.mlock", &[]);
    let r = f.h("monitor.find", &[object, f.i32(1)]);
    let owner = r.load(Ptr, OWNER);
    f.if_(owner.eq(0), || {
        r.store(OWNER, me);
        r.store(COUNT, f.i64(1));
        f.h("thread.munlock", &[]);
        f.ret_void()
    });
    f.if_(owner.eq(me), || {
        r.store(COUNT, r.load(I64, COUNT) + 1);
        f.h("thread.munlock", &[]);
        f.ret_void()
    });
    me.store(SAVED, f.i64(1));
    store(f, 4, me.offset(GRANTED as i64), f.i64(0));
    me.store(QUEUE, f.i32(2));
    enqueue(r, EHEAD, ETAIL, me);
    f.h("thread.munlock", &[]);
    until_granted(f);
    f.ret_void()
}

/// The record of the monitor of `object`, which the running thread
/// must own: with the lock of the table. Throws an
/// `IllegalMonitorStateException` otherwise.
fn owned<'a>(f: &'a Fb<'a>, object: V<'a>) -> V<'a> {
    f.h("thread.mlock", &[]);
    let r = f.h("monitor.find", &[object, f.i32(0)]);
    let bad = || {
        f.h("thread.munlock", &[]);
        f.throw_new("java/lang/IllegalMonitorStateException", f.lit("current thread is not owner"))
    };
    f.if_(r.eq(0), bad);
    f.if_(r.load(Ptr, OWNER).ne(tp(f)), bad);
    r
}

/// `jvm.monitor.exit(object)`: `monitorexit`.
fn exit_monitor(f: &Fb) {
    let r = owned(f, f.param(0));
    let count = r.load(I64, COUNT) - 1;
    f.if_else(
        count.sgt(0),
        || r.store(COUNT, count),
        || {
            f.h("monitor.handoff", &[r]);
        },
    );
    f.h("thread.munlock", &[]);
    f.ret_void()
}

/// `jvm.monitor.wait(object, millis)`: `Object.wait`.
fn wait(f: &Fb) {
    let (object, millis) = (f.param(0), f.param(1));
    f.if_(millis.slt(0), || f.throw_new("java/lang/IllegalArgumentException", f.lit("timeout value is negative")));
    let r = owned(f, object);
    f.if_(interrupted(f, true).ne(0), || {
        f.h("thread.munlock", &[]);
        f.throw_new("java/lang/InterruptedException", f.null())
    });
    let me = tp(f);
    me.store(SAVED, r.load(I64, COUNT));
    store(f, 4, me.offset(GRANTED as i64), f.i64(0));
    me.store(WAITING, r);
    me.store(QUEUE, f.i32(1));
    enqueue(r, WHEAD, WTAIL, me);
    f.h("monitor.handoff", &[r]);
    f.h("thread.munlock", &[]);
    let end = now(f) + millis * 1_000_000;
    f.loop_(|| {
        let me = tp(f);
        let seq = load(f, 4, me.offset(EVENT as i64));
        f.if_(load(f, 4, me.offset(GRANTED as i64)).ne(0), || f.break_());
        let left = f.var_of(f.i64(-1));
        f.if_(millis.sgt(0), || left.set(end - now(f)));
        let late = millis.sgt(0) & left.get().sle(0);
        f.if_(late | interrupted(f, false).ne(0), || {
            // Out of the waiters, to enter again.
            f.h("thread.mlock", &[]);
            f.if_(me.load(I32, QUEUE).eq(1), || {
                let r = me.load(Ptr, WAITING);
                let prev = f.var_of(r.offset(WHEAD as i64));
                let last = f.var_of(f.null());
                f.while_(
                    || prev.get().load(Ptr, 0).ne(me),
                    || {
                        last.set(prev.get().load(Ptr, 0));
                        prev.set(last.get().offset(QNEXT as i64));
                    },
                );
                prev.get().store(0, me.load(Ptr, QNEXT));
                f.if_(r.load(Ptr, WTAIL).eq(me), || r.store(WTAIL, last.get()));
                f.if_else(
                    r.load(Ptr, OWNER).eq(0),
                    || {
                        me.store(QUEUE, f.i32(0));
                        r.store(OWNER, me);
                        r.store(COUNT, me.load(I64, SAVED));
                        store(f, 4, me.offset(GRANTED as i64), f.i64(1));
                    },
                    || {
                        me.store(QUEUE, f.i32(2));
                        enqueue(r, EHEAD, ETAIL, me);
                    },
                );
            });
            f.h("thread.munlock", &[]);
            f.continue_();
        });
        f.h("gc.block", &[me.offset(EVENT as i64), seq.int(), left.get()]);
    });
    f.if_(interrupted(f, true).ne(0), || f.throw_new("java/lang/InterruptedException", f.null()));
    f.ret_void()
}

/// `jvm.monitor.notify(object, all)`: `notify`, or `notifyAll` if `all`
/// is not 0: the waiters wait to enter.
fn notify(f: &Fb) {
    let (object, all) = (f.param(0), f.param(1));
    let r = owned(f, object);
    f.loop_(|| {
        let w = r.load(Ptr, WHEAD);
        f.if_(w.eq(0), || f.break_());
        let next = w.load(Ptr, QNEXT);
        r.store(WHEAD, next);
        f.if_(next.eq(0), || r.store(WTAIL, f.null()));
        w.store(QUEUE, f.i32(2));
        enqueue(r, EHEAD, ETAIL, w);
        f.if_(all.eq(0), || f.break_());
    });
    f.h("thread.munlock", &[]);
    f.ret_void()
}

/// `jvm.thread.init_wait(state)`: sleeps at a safepoint until another
/// thread ends the initialization of a class (whose state is the byte at
/// `state`) or a little while has passed.
fn init_wait(f: &Fb) {
    let state = f.param(0);
    let seq = f.addr(GLOBALS).offset(INIT_SEQ as i64);
    let n = load(f, 4, seq);
    f.if_(load(f, 1, state).eq(1), || {
        f.h("gc.block", &[seq, n.int(), f.i64(1_000_000)]);
    });
    f.ret_void()
}

/// The owner of the initialization of a class: the bytes 4 to 8 of its
/// statics hold the low bits of the block of the thread that runs it.
pub(crate) fn init_owner<'a>(f: &'a Fb<'a>) -> V<'a> {
    tp(f).bitcast(I64).int()
}

/// The number of `Thread-N` and the identifiers of new threads.
pub(crate) fn next_number(f: &Fb<'_>) {
    globals(f.w);
    let at = f.addr(GLOBALS).offset(NUMBERS as i64);
    f.ret(rmw(f, "add", 4, at, f.i64(1)).int())
}

pub(crate) fn next_id(f: &Fb<'_>) {
    globals(f.w);
    let at = f.addr(GLOBALS).offset(TIDS as i64);
    f.ret(rmw(f, "add", 8, at, f.i64(1)))
}

/// `yield`.
pub(crate) fn yield_now(f: &Fb<'_>) {
    call(f, "__ryvex_thread_yield", &[], Some(I64));
}

/// The poll at a branch back: stops there if a collection asks.
pub(crate) fn poll(f: &Fb<'_>) {
    globals(f.w);
    let stop = f.addr(GLOBALS).load(I32, STOP);
    f.if_(stop.ne(0), || {
        f.h("gc.poll", &[]);
    });
}

/// The bytes of a value of type `ty` in memory.
fn size_of(ty: Type) -> u32 {
    match ty {
        I8 => 1,
        Type::I16 => 2,
        I32 | Type::F32 => 4,
        _ => 8,
    }
}

/// Reads a value of type `ty` (the storage of a field) at `at`, as one
/// atomic access.
pub(crate) fn load_typed<'a>(f: &'a Fb<'a>, ty: Type, at: V<'a>) -> V<'a> {
    let v = load(f, size_of(ty), at);
    match ty {
        Type::F32 => v.int().bitcast(ty),
        Type::F64 | Ptr => v.bitcast(ty),
        I64 => v,
        _ => v.trunc(ty),
    }
}

/// Writes `v` at `at`, as one atomic access.
pub(crate) fn store_typed<'a>(f: &'a Fb<'a>, at: V<'a>, v: V<'a>) {
    let ty = v.ty();
    let bits = match ty {
        Type::F32 => v.bitcast(I32),
        Type::F64 => v.bitcast(I64),
        _ => v,
    };
    store(f, size_of(ty), at, bits);
}
