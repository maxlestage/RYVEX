//! Memory: the allocator and the garbage collector, written in the IR.
//!
//! # The heap
//!
//! [`Options::heap_bytes`](crate::Options) bytes of zeroed static data,
//! `jvm.heap`, cut in pages of 4 KiB. A page is free, or holds objects of
//! one size (a multiple of 16 bytes up to 2048, among [`SIZES`]), or is
//! part of a run of pages that holds one larger object. `jvm.gc.pages`
//! says which, 8 bytes a page: the size of the cells (0 when free, 1 for
//! the first page of a run, 2 for the others), then the length of the run
//! or the distance to its first page.
//!
//! Each size has a list of free cells. A cell is free when its first
//! word, where an object has its class, is zero; its second word links
//! the list and the rest is zero, so that an object comes zeroed.
//! `jvm.alloc` takes a cell from the list; when the list is empty a page
//! is cut into cells. Pages of cells are taken from the start of the heap
//! and runs from its end, so that small objects that live long do not
//! stand between the pages a large one needs; the pages in between were
//! never used, and the system gives the memory of the heap as the program
//! first touches it.
//!
//! # The collector
//!
//! A mark and sweep collector that does not move objects: the library
//! keeps addresses inside arrays in its frames, hash codes come from
//! addresses, and constants live outside the heap, all of which a moving
//! collector would have to follow. It runs when an allocation needs a
//! page and the heap has grown to twice what the objects filled after the
//! last collection (or that and 8 MiB, a quarter of a heap smaller than
//! 32 MiB), provided the program has allocated since: see `sweep`. It
//! also runs when no page is left, and at `System.gc()`.
//!
//! - Roots: the stack of roots that every function keeps (see `roots`),
//!   whose entries may be any address (one inside an object stands for
//!   the object, one that is no object of the heap is skipped); and the
//!   cells listed in `jvm.gc.statics`: the static fields of reference
//!   type, the caches of the library, the failures of class initializers.
//! - Marking: the mark is the low bit of the first word of an object,
//!   set only while the collector runs. Objects wait in a stack,
//!   `jvm.gc.marks`; when it is full an object is marked without being
//!   pushed, and the heap is then walked for marked objects with
//!   unmarked references until none is left. References are found from
//!   the class: the offsets in `<class>.$refs`, or every element of an
//!   array of references.
//! - Sweeping: every cell that is not marked is cleared and goes to the
//!   list of its size; a page with no object left, and the run of a dead
//!   large object, are free pages again.
//!
//! # References
//!
//! An object of a subclass of `java.lang.ref.Reference` (the flag
//! `FLAG_REFERENCE` of its class) has its `referent` left out of the
//! offsets of `$refs`. When the collector scans one whose referent is an
//! object of the heap not marked yet, it links it in a list of the
//! references found (through the field `discovered`, the last one
//! pointing at itself, so that a reference in the list never has a null
//! link and is not linked twice). Once nothing more can be marked, every
//! reference of that list whose referent is still not marked has its
//! referent set to null, all at once (the world is stopped when there are
//! threads), and goes to the list of the references to enqueue,
//! `jvm.gc.refs`, if its queue is a `ReferenceQueue` other than the
//! `ReferenceQueue.NULL` of the JDK. That list is a static root, so that
//! the references in it live until they are given to their queues.
//!
//! The collector calls no Java code. `jvm.ref.drain` takes the list (with
//! the heap lock when there are threads) and calls
//! `ReferenceQueue.enqueue` for each reference, as the thread
//! `Reference Handler` of the JDK does, of which there is none here. It
//! runs at the end of `System.gc()` and `Runtime.gc()`, and before
//! `ReferenceQueue.poll` and `remove` look at a queue (see `subst`): a
//! reference the collector cleared is in its queue by the time the
//! program looks, and `WeakHashMap`, which polls its queue at each
//! operation, loses its entries whose keys were collected.
//!
//! A `SoftReference` (the flag `FLAG_SOFT`) keeps its referent as a
//! strong one would, until an allocation finds no memory after a
//! collection: the allocator then collects once more with the soft
//! references treated as weak ones, if the first collection kept any
//! (`SOFT_KEPT`), before it gives up. So the soft references are all
//! cleared before an `OutOfMemoryError`, as Java guarantees, and never
//! before memory runs out (`System.gc()` keeps them). A
//! `PhantomReference` is cleared as a weak one; there are no finalizers,
//! so nothing can make its referent reachable again.
//!
//! When a collection does not free enough, `jvm.alloc` ends the program
//! with the message of `java` for an `OutOfMemoryError`; `jvm.try_alloc`
//! gives null instead, from which the allocation instructions of the
//! bytecode throw an `OutOfMemoryError` that the program can catch.
//!
//! The collector does not run while the runtime makes one of its own
//! exceptions (`jvm.gc.quiet`, see `runtime::quiet`): if the heap is full
//! then, the program ends as with `jvm.alloc`.
//!
//! With [`Options::gc_stress`](crate::Options) every allocation collects
//! first, and each reference the collector follows is checked to be an
//! object: a root that is missing is then found at once.

use crate::GcFault;
use crate::bytes;
use crate::emit::{Fb, V};
use crate::roots;
use crate::runtime::{Helper, java, plain};
use crate::world::*;
use ryvex_ir::{Data, Function, Inst, Linkage, Reloc, RelocForm, Type, Value};
use std::collections::{HashMap, HashSet};

use Type::{I8, I32, I64, Ptr};

const PAGE_SHIFT: i64 = 12;
const PAGE: i64 = 1 << PAGE_SHIFT;
/// The sizes of the cells: multiples of 16.
const SIZES: [u32; 21] =
    [16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 1024, 1360, 2048];
const SMALL_MAX: i64 = 2048;
/// The threshold of the first collection and the least growth between
/// two, for a heap of four times as much or more.
const MIN_THRESHOLD: u64 = 32 << 20;

/// The bytes of the stack of roots, and how many of them a frame may
/// start in: the rest holds the largest frame.
pub(crate) const ROOT_BYTES: u64 = 16 << 20;
pub(crate) const ROOT_MARGIN: u64 = 1 << 20;

const HEAP: &str = "jvm.heap";
const PAGES: &str = "jvm.gc.pages";
const MARKS: &str = "jvm.gc.marks";
const STATE: &str = "jvm.gc.state";
const CLASSES: &str = "jvm.gc.classes";
const STATICS: &str = "jvm.gc.statics";
/// A count: while it is not zero the allocator does not collect.
const QUIET: &str = "jvm.gc.quiet";
/// The lists of references (see the module): the references to enqueue
/// (a static root), the references found by the collection that runs,
/// whether it clears the soft references, and how many soft references
/// it kept.
const REFS: &str = "jvm.gc.refs";
const PENDING: i32 = 0;
const DISCOVERED: i32 = 8;
const CLEAR_SOFT: i32 = 16;
const SOFT_KEPT: i32 = 24;
/// Where the fields of a `Reference` are, written when the module is
/// finished, all classes known: the offsets of `referent`, `discovered`
/// and `queue`, and the class of `ReferenceQueue.NULL`
/// (`ReferenceQueue$Null`), whose queues take nothing.
const LAYOUT: &str = "jvm.gc.reference";
/// The address of `jvm.ref.drain` if the program has references, null
/// otherwise: what `System.gc()` calls after the collection.
const DRAIN: &str = "jvm.gc.handler";
/// The end of the name of the body of a function that counts itself in
/// `jvm.gc.quiet`: see [`crate::runtime::quiet`].
pub(crate) const QUIET_BODY: &str = ".do";

/// The symbol of the count of the functions the collector must not run
/// in.
pub(crate) fn quiet(w: &World<'_>) -> String {
    if !w.has_data(QUIET) {
        zeros(w, QUIET, 8, 8);
    }
    QUIET.into()
}

// The fields of `jvm.gc.state`.
/// The pages never used are those from `LOW` to `HIGH`: pages of cells
/// are taken from the start of the heap, runs of pages from its end.
const LOW: i32 = 0;
/// Pages in use.
const USED: i32 = 8;
/// The pages in use from which an allocation that needs a page collects
/// first, whatever its size.
const THRESHOLD: i32 = 16;
/// Where the search for free pages below `LOW` goes on.
const CURSOR: i32 = 24;
/// Free pages below `LOW` and from `HIGH`.
const FREED: i32 = 32;
/// Entries of the stack of marked objects.
const SP: i32 = 40;
const OVERFLOWED: i32 = 48;
const COLLECTIONS: i32 = 56;
const HIGH: i32 = 64;
/// Where the search for free pages from `HIGH` goes on.
const HIGH_CURSOR: i32 = 72;
/// The pages in use from which an allocation that needs a page collects
/// first if `QUOTA` bytes of its size were given since the last
/// collection.
const SOFT: i32 = 80;
const QUOTA: i32 = 88;
/// The lists of free cells, one address per size.
const LISTS: i32 = 96;
/// The bytes given to each size since the last collection, in cells it
/// left free and in pages taken since; the last entry is for the runs.
const GIVEN: i32 = LISTS + 8 * SIZES.len() as i32;

/// The page kinds that are not a size of cells.
const FREE: i64 = 0;
const RUN: i64 = 1;
const RUN_MORE: i64 = 2;

pub(crate) const HELPERS: &[Helper] = &[
    plain("alloc", &[I64], Some(Ptr), |f| locked_alloc(f, true)),
    plain("try_alloc", &[I64], Some(Ptr), |f| locked_alloc(f, false)),
    plain("gc.take", &[I64], Some(Ptr), |f| alloc(f, false)),
    plain("gc.small", &[I64], Some(Ptr), small),
    plain("gc.large", &[I64], Some(Ptr), large),
    plain("gc.cell_page", &[], Some(I64), cell_page),
    plain("gc.page_run", &[I64], Some(I64), page_run),
    plain("gc.collect", &[], None, collect),
    // A collection that clears the soft references too.
    plain("gc.collect_all", &[], None, |f| {
        memory(f);
        let refs = f.addr(REFS);
        refs.store(CLEAR_SOFT, f.i64(1));
        f.h("gc.collect", &[]);
        refs.store(CLEAR_SOFT, f.i64(0));
        f.ret_void()
    }),
    plain("gc.references", &[], None, clear_references),
    java("ref.drain", &[], None, drain_references),
    plain("gc.run", &[], None, |f| {
        if f.w.threads {
            f.h("gc.lock", &[]);
            f.h("gc.collect", &[]);
            f.h("gc.unlock", &[]);
        } else {
            f.h("gc.collect", &[]);
        }
        f.ret_void()
    }),
    plain("gc.mark", &[Ptr], None, mark),
    plain("gc.root", &[Ptr], None, root),
    plain("gc.scan", &[Ptr], None, scan),
    plain("gc.drain", &[], None, drain),
    plain("gc.rescan", &[], None, rescan),
    plain("gc.sweep", &[], None, sweep),
    plain("gc.clear", &[Ptr, I64], None, clear),
    plain("gc.oom", &[], None, |f| {
        f.write_text(2, "Exception in thread \"main\" java.lang.OutOfMemoryError: Java heap space\n");
        f.sys_exit(f.i32(1));
        f.trap()
    }),
    plain("gc.overflow", &[], None, |f| {
        f.write_text(2, "Exception in thread \"main\" java.lang.StackOverflowError\n");
        f.sys_exit(f.i32(1));
        f.trap()
    }),
    plain("gc.broken", &[], None, |f| {
        f.write_text(2, "ryvex-jvm: the collector found a reference to something that is no object\n");
        f.sys_exit(f.i32(70));
        f.trap()
    }),
    plain("gc.free_bytes", &[], Some(I64), |f| {
        memory(f);
        let state = f.addr(STATE);
        f.ret((f.i64(pages(f)) - state.load(I64, USED)) << PAGE_SHIFT)
    }),
];

/// The functions that may collect by themselves; the others may when
/// they call one that does.
const SAFEPOINTS: [&str; 3] = ["jvm.alloc", "jvm.try_alloc", "jvm.gc.run"];

/// The pages of the heap.
fn pages(f: &Fb) -> i64 {
    (f.w.options.heap_bytes >> PAGE_SHIFT) as i64
}

/// The pages in use at which the first collection runs, and the least
/// number of pages taken between two collections: a quarter of a small
/// heap.
fn least_threshold(f: &Fb) -> i64 {
    ((MIN_THRESHOLD >> PAGE_SHIFT) as i64).min(pages(f) / 4).max(1)
}

/// The entries of the stack of marked objects.
fn mark_entries(f: &Fb) -> i64 {
    (f.w.options.heap_bytes / 64).clamp(4096, 16 << 20) as i64 / 8
}

fn zeros(w: &World<'_>, name: &str, bytes: u64, align: u32) {
    w.add_data(Data {
        name: name.into(),
        linkage: Linkage::Local,
        writable: true,
        align,
        bytes: vec![],
        zeros: bytes,
        section: None,
        relocs: vec![],
    });
}

/// The memory of the allocator and of the collector.
fn memory(f: &Fb) {
    let w = f.w;
    if w.has_data(HEAP) {
        return;
    }
    let pages = pages(f) as u64;
    zeros(w, HEAP, pages << PAGE_SHIFT, 16);
    zeros(w, PAGES, pages.max(1) * 8, 8);
    zeros(w, MARKS, mark_entries(f) as u64 * 8, 8);
    zeros(w, roots::ROOTS, ROOT_BYTES, 8);
    zeros(w, REFS, 32, 8);
    w.root(REFS, PENDING as u32, 1);
    w.add_data(Data {
        name: roots::TOP.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes: vec![0; 8],
        zeros: 0,
        section: None,
        relocs: vec![Reloc { offset: 0, symbol: roots::ROOTS.into(), addend: 0, form: RelocForm::Abs64 }],
    });
    let mut state = vec![0; GIVEN as usize + 8 * (SIZES.len() + 1)];
    bytes::put_u64(w.order(), &mut state, THRESHOLD as usize, least_threshold(f) as u64);
    bytes::put_u64(w.order(), &mut state, SOFT as usize, least_threshold(f) as u64);
    bytes::put_u64(w.order(), &mut state, QUOTA as usize, (least_threshold(f) as u64) << (PAGE_SHIFT - 1));
    bytes::put_u64(w.order(), &mut state, HIGH as usize, pages);
    bytes::put_u64(w.order(), &mut state, HIGH_CURSOR as usize, pages);
    w.add_data(Data {
        name: STATE.into(),
        linkage: Linkage::Local,
        writable: true,
        align: 8,
        bytes: state,
        zeros: 0,
        section: None,
        relocs: vec![],
    });
    // For each size in units of 16 bytes, less one, the number of its
    // list; then the size of the cells of each list.
    let mut classes = vec![];
    for units in 1..=(SMALL_MAX as u32 / 16) {
        classes.push(SIZES.iter().position(|&s| s >= units * 16).expect("the last size is the largest") as u8);
    }
    for size in SIZES {
        bytes::u32(w.order(), &mut classes, size);
    }
    w.add_data(Data {
        name: CLASSES.into(),
        linkage: Linkage::Local,
        writable: false,
        align: 4,
        bytes: classes,
        zeros: 0,
        section: None,
        relocs: vec![],
    });
    // The collector is made with the allocator.
    for name in ["gc.collect", "gc.overflow"] {
        w.helper(name);
    }
}

/// The size of the cells of the list `class`.
fn cell_size<'a>(f: &'a Fb<'a>, class: V<'a>) -> V<'a> {
    f.addr(CLASSES).offset(class * 4).load(I32, SMALL_MAX as i32 / 16).zext(I64)
}

/// The address of the page `page`.
fn page_address<'a>(f: &'a Fb<'a>, page: V<'a>) -> V<'a> {
    f.addr(HEAP).offset(page << PAGE_SHIFT)
}

/// The entry of the page `page` in the table of pages.
fn page_entry<'a>(f: &'a Fb<'a>, page: V<'a>) -> V<'a> {
    f.addr(PAGES).offset(page << 3)
}

/// Takes the first cell of the list at `list`, which is not empty.
fn pop<'a>(list: V<'a>, cell: V<'a>) {
    list.store(LISTS, cell.load(Ptr, 8));
    cell.store(8, cell.f.null());
}

/// `jvm.alloc` and `jvm.try_alloc`: [`alloc`], behind the heap lock when
/// there are threads (see `threads`).
fn locked_alloc(f: &Fb, fatal: bool) {
    if !f.w.threads {
        return alloc(f, fatal);
    }
    memory(f);
    f.h("gc.lock", &[]);
    let p = f.h("gc.take", &[f.param(0)]);
    f.h("gc.unlock", &[]);
    if fatal {
        f.if_(p.eq(0), || {
            f.h("gc.oom", &[]);
        });
    }
    f.ret(p)
}

/// `(bytes) -> memory`: `bytes` of zeros, aligned to 16. `jvm.alloc` ends
/// the program when there is no memory left, `jvm.try_alloc` gives null.
fn alloc(f: &Fb, fatal: bool) {
    memory(f);
    if f.w.options.gc_stress {
        f.if_(f.addr(quiet(f.w)).load(I64, 0).eq(0), || {
            f.h("gc.collect", &[]);
        });
    }
    let size = (f.param(0) + 15) & -16;
    let size = f.select(size.eq(0), f.i64(16), size);
    let done = |p: V| {
        if fatal {
            f.if_(p.eq(0), || {
                f.h("gc.oom", &[]);
            });
        }
        f.ret(p)
    };
    f.if_(size.ule(SMALL_MAX), || {
        let class = f.addr(CLASSES).offset((size - 1).lshr(4)).load(I8, 0).zext(I64);
        let list = f.addr(STATE).offset(class << 3);
        let cell = list.load(Ptr, LISTS);
        f.if_(cell.ne(0), || {
            pop(list, cell);
            f.ret(cell)
        });
        done(f.h("gc.small", &[class]))
    });
    done(f.h("gc.large", &[size]))
}

/// `(class) -> cell`: a cell of the list `class`, which is empty: after
/// a collection if one is due, or from a new page. Null when there is no
/// memory left.
fn small(f: &Fb) {
    let class = f.param(0);
    let state = f.addr(STATE);
    let list = state.offset(class << 3);
    let collected = f.var(I32);
    let take = || {
        let cell = list.load(Ptr, LISTS);
        f.if_(cell.ne(0), || {
            pop(list, cell);
            f.ret(cell)
        });
    };
    let collect = |all: bool| {
        f.h(if all { "gc.collect_all" } else { "gc.collect" }, &[]);
        collected.set(f.i32(if all { 2 } else { 1 }));
        take();
    };
    let quiet = f.addr(quiet(f.w)).load(I64, 0).ne(0);
    f.if_(due(f, state.load(I64, USED), list) & quiet.not(), || collect(false));
    f.loop_(|| {
        let page = f.h("gc.cell_page", &[]);
        f.if_(page.sge(0), || {
            let size = cell_size(f, class);
            page_entry(f, page).store(0, size.int());
            let start = page_address(f, page);
            // The cells are linked from the last to the first.
            let at = f.var_of(f.i64(PAGE).udiv(size) * size);
            let next = f.var_of(f.null());
            f.while_(
                || at.get().sgt(0),
                || {
                    at.set(at.get() - size);
                    let cell = start.offset(at.get());
                    cell.store(8, next.get());
                    next.set(cell);
                },
            );
            list.store(LISTS, next.get());
            state.store(USED, state.load(I64, USED) + 1);
            list.store(GIVEN, list.load(I64, GIVEN) + PAGE);
            take();
        });
        collect_again(f, collected, quiet, collect);
    });
    f.trap();
}

/// When the pages an allocation needs are not there: collects, or, after
/// a collection that kept the referents of soft references, collects
/// again clearing them (`collect(true)`); returns null when that is
/// done or cannot be.
fn collect_again<'a>(f: &'a Fb<'a>, collected: crate::emit::Var<'a>, quiet: V<'a>, collect: impl Fn(bool)) {
    f.if_(quiet | collected.get().eq(2), || f.ret(f.null()));
    f.if_else(
        collected.get().eq(0),
        || collect(false),
        || {
            f.if_(f.addr(REFS).load(I64, SOFT_KEPT).eq(0), || f.ret(f.null()));
            collect(true);
        },
    );
}

/// Whether a collection is due before pages are taken, `used` being the
/// pages in use: see the fields of the state. `size` is the state offset
/// by the size the pages are for.
fn due<'a>(f: &'a Fb<'a>, used: V<'a>, size: V<'a>) -> V<'a> {
    let state = f.addr(STATE);
    let much = size.load(I64, GIVEN).sge(state.load(I64, QUOTA));
    used.sge(state.load(I64, THRESHOLD)) | (used.sge(state.load(I64, SOFT)) & much)
}

/// `(bytes) -> memory`: a run of pages for an object above the sizes of
/// the cells; null when there is no memory left.
fn large(f: &Fb) {
    let size = f.param(0);
    let state = f.addr(STATE);
    let n = (size + (PAGE - 1)).lshr(PAGE_SHIFT);
    f.if_(n.ugt(pages(f)), || f.ret(f.null()));
    let collected = f.var(I32);
    let collect = |all: bool| {
        f.h(if all { "gc.collect_all" } else { "gc.collect" }, &[]);
        collected.set(f.i32(if all { 2 } else { 1 }));
    };
    let given = state.offset(f.i64(8 * SIZES.len() as i64));
    let quiet = f.addr(quiet(f.w)).load(I64, 0).ne(0);
    f.if_(due(f, state.load(I64, USED) + n - 1, given) & quiet.not(), || collect(false));
    f.loop_(|| {
        let page = f.h("gc.page_run", &[n]);
        f.if_(page.sge(0), || {
            let entry = page_entry(f, page);
            entry.store(0, f.i32(RUN));
            entry.store(4, n.int());
            let i = f.var_of(f.i64(1));
            f.while_(
                || i.get().slt(n),
                || {
                    let more = page_entry(f, page + i.get());
                    more.store(0, f.i32(RUN_MORE));
                    more.store(4, i.get().int());
                    i.add(1);
                },
            );
            state.store(USED, state.load(I64, USED) + n);
            given.store(GIVEN, given.load(I64, GIVEN) + (n << PAGE_SHIFT));
            f.ret(page_address(f, page));
        });
        collect_again(f, collected, quiet, collect);
    });
    f.trap();
}

/// Looks for `n` free pages in a row from the page at `cursor` of the
/// state to `limit`, and returns the first if there are: the search goes
/// on from where the last one stopped, until the next collection.
fn search<'a>(f: &'a Fb<'a>, cursor: i32, limit: V<'a>, n: V<'a>) {
    let state = f.addr(STATE);
    f.if_(state.load(I64, FREED).sge(n), || {
        let (i, run) = (f.var_of(state.load(I64, cursor)), f.var(I64));
        f.while_(
            || i.get().slt(limit),
            || {
                let free = page_entry(f, i.get()).load(I32, 0).eq(FREE);
                i.add(1);
                f.if_(free.not(), || {
                    run.set(f.i64(0));
                    f.continue_()
                });
                run.add(1);
                f.if_(run.get().eq(n), || {
                    state.store(cursor, i.get());
                    state.store(FREED, state.load(I64, FREED) - n);
                    f.ret(i.get() - n)
                });
            },
        );
        state.store(cursor, i.get() - run.get());
    });
}

/// `() -> page`: a free page for cells, which is zeros; -1 if there is
/// none. The first pages of the heap are taken first.
fn cell_page(f: &Fb) {
    let state = f.addr(STATE);
    let (low, high) = (state.load(I64, LOW), state.load(I64, HIGH));
    search(f, CURSOR, low, f.i64(1));
    f.if_(low.slt(high), || {
        state.store(LOW, low + 1);
        f.ret(low)
    });
    search(f, HIGH_CURSOR, f.i64(pages(f)), f.i64(1));
    f.ret(f.i64(-1));
}

/// `(n) -> page`: the first of `n` free pages in a row, which are zeros;
/// -1 if there are none. The last pages of the heap are taken first.
fn page_run(f: &Fb) {
    let n = f.param(0);
    let state = f.addr(STATE);
    let (low, high) = (state.load(I64, LOW), state.load(I64, HIGH));
    search(f, HIGH_CURSOR, f.i64(pages(f)), n);
    f.if_((high - n).sge(low), || {
        state.store(HIGH, high - n);
        f.ret(high - n)
    });
    search(f, CURSOR, low, n);
    f.ret(f.i64(-1));
}

/// Collects: marks what the roots reach, frees the rest.
fn collect(f: &Fb) {
    memory(f);
    let state = f.addr(STATE);
    state.store(SP, f.i64(0));
    f.addr(REFS).store(SOFT_KEPT, f.i64(0));
    if f.w.threads {
        // The other threads stop; the stacks of roots of every thread.
        f.h("gc.stop", &[]);
        crate::threads::mark_threads(f);
    } else {
        // The stack of roots.
        let at = f.var_of(f.addr(roots::ROOTS));
        let top = f.addr(roots::TOP).load(Ptr, 0);
        f.while_(
            || at.get().bitcast(I64).ult(top.bitcast(I64)),
            || {
                f.h("gc.root", &[at.get().load(Ptr, 0)]);
                at.set(at.get().offset(8));
            },
        );
    }
    // The static cells: runs of references, each an address and a count.
    if f.w.options.gc_fault != Some(GcFault::Statics) {
        let table = f.addr(STATICS);
        let runs = table.load(I64, 0);
        let r = f.var(I64);
        f.while_(
            || r.get().slt(runs),
            || {
                let entry = table.offset(r.get() << 4);
                let (cells, count) = (entry.load(Ptr, 8), entry.load(I64, 16));
                let i = f.var_of(f.i64(0));
                f.while_(
                    || i.get().slt(count),
                    || {
                        f.h("gc.mark", &[cells.offset(i.get() << 3).load(Ptr, 0)]);
                        i.add(1);
                    },
                );
                r.add(1);
            },
        );
    }
    f.h("gc.drain", &[]);
    f.while_(
        || state.load(I64, OVERFLOWED).ne(0),
        || {
            state.store(OVERFLOWED, f.i64(0));
            f.h("gc.rescan", &[]);
        },
    );
    f.h("gc.references", &[]);
    f.h("gc.sweep", &[]);
    if f.w.threads {
        f.h("gc.resume", &[]);
    }
    state.store(COLLECTIONS, state.load(I64, COLLECTIONS) + 1);
    f.ret_void();
}

/// `(reference)`: marks an object of the heap that is not marked yet, and
/// pushes it if it holds references. Null and the objects outside the
/// heap (constants) are left alone.
fn mark(f: &Fb) {
    let p = f.param(0);
    let state = f.addr(STATE);
    let offset = p.bitcast(I64) - f.addr(HEAP).bitcast(I64);
    f.if_(offset.uge(pages(f) << PAGE_SHIFT), || f.ret_void());
    let header = p.load(I64, 0);
    if f.w.options.gc_stress {
        // A reference is the start of a cell in use or of a run.
        let entry = page_entry(f, offset.lshr(PAGE_SHIFT));
        let kind = entry.load(I32, 0).zext(I64);
        let within = offset & (PAGE - 1);
        let cell = f.select(kind.ugt(RUN_MORE), kind, f.i64(PAGE));
        let bad = kind.eq(FREE) | kind.eq(RUN_MORE) | within.urem(cell).ne(0) | header.eq(0);
        f.if_(bad, || {
            f.h("gc.broken", &[]);
        });
    }
    f.if_((header & 1).ne(0), || f.ret_void());
    p.store(0, header | 1);
    let class = header.bitcast(Ptr);
    let array = (class.load(I32, CLASS_FLAGS) & FLAG_ARRAY).ne(0);
    let holds = f.select(array, class.load(Ptr, CLASS_ELEM), class.load(Ptr, CLASS_REFS));
    f.if_(holds.eq(0), || f.ret_void());
    let sp = state.load(I64, SP);
    f.if_(sp.sge(mark_entries(f)), || {
        state.store(OVERFLOWED, f.i64(1));
        f.ret_void()
    });
    f.addr(MARKS).offset(sp << 3).store(0, p);
    state.store(SP, sp + 1);
    f.ret_void();
}

/// `(address)`: marks the object an entry of the stack of roots stands
/// for, if any: the entry may be null, an address outside the heap, the
/// address of an object or an address inside one.
fn root(f: &Fb) {
    let p = f.param(0);
    let offset = p.bitcast(I64) - f.addr(HEAP).bitcast(I64);
    f.if_(offset.uge(pages(f) << PAGE_SHIFT), || f.ret_void());
    let page = f.var_of(offset.lshr(PAGE_SHIFT));
    let entry = page_entry(f, page.get());
    let kind = entry.load(I32, 0).zext(I64);
    f.if_(kind.eq(FREE), || f.ret_void());
    let start = f.var(Ptr);
    f.if_else(
        kind.ule(RUN_MORE),
        || {
            f.if_(kind.eq(RUN_MORE), || page.set(page.get() - entry.load(I32, 4).zext(I64)));
            start.set(page_address(f, page.get()));
        },
        || {
            let within = offset & (PAGE - 1);
            let cell = within.udiv(kind) * kind;
            // The end of a page may be too short for a cell.
            f.if_((cell + kind).ugt(PAGE), || f.ret_void());
            start.set(page_address(f, page.get()).offset(cell));
        },
    );
    // A free cell: the entry is stale.
    f.if_(start.get().load(I64, 0).eq(0), || f.ret_void());
    f.h("gc.mark", &[start.get()]);
    f.ret_void();
}

/// `(object)`: marks what a marked object refers to.
fn scan(f: &Fb) {
    let p = f.param(0);
    let class = (p.load(I64, 0) & -2).bitcast(Ptr);
    f.if_((class.load(I32, CLASS_FLAGS) & FLAG_ARRAY).ne(0), || {
        if f.w.options.gc_fault != Some(GcFault::ArrayElements) {
            f.if_(class.load(Ptr, CLASS_ELEM).ne(0), || {
                let n = f.len(p).zext(I64);
                let i = f.var(I64);
                f.while_(
                    || i.get().slt(n),
                    || {
                        f.h("gc.mark", &[p.offset(i.get() << 3).load(Ptr, ARRAY_DATA)]);
                        i.add(1);
                    },
                );
            });
        }
        f.ret_void()
    });
    if f.w.options.gc_fault != Some(GcFault::Fields) {
        let refs = class.load(Ptr, CLASS_REFS);
        f.if_(refs.ne(0), || {
            let n = refs.load(I32, 0).zext(I64);
            let i = f.var(I64);
            f.while_(
                || i.get().slt(n),
                || {
                    let field = refs.offset(i.get() << 2).load(I32, 4).zext(I64);
                    f.h("gc.mark", &[p.offset(field).load(Ptr, 0)]);
                    i.add(1);
                },
            );
        });
    }
    f.if_((class.load(I32, CLASS_FLAGS) & FLAG_REFERENCE).ne(0), || discover(f, p, class));
    f.ret_void();
}

/// In `scan`, for the reference `p` of the class `class`: marks its
/// referent if it is soft and soft references are kept, or links it in
/// the list of the references found if its referent is an object of the
/// heap not marked yet and it is not linked already. Returns.
fn discover<'a>(f: &'a Fb<'a>, p: V<'a>, class: V<'a>) {
    let (layout, refs) = (f.addr(LAYOUT), f.addr(REFS));
    let referent = p.offset(layout.load(I64, 0)).load(Ptr, 0);
    f.if_(referent.eq(0), || f.ret_void());
    let soft = (class.load(I32, CLASS_FLAGS) & FLAG_SOFT).ne(0);
    f.if_(soft & refs.load(I64, CLEAR_SOFT).eq(0), || {
        refs.store(SOFT_KEPT, refs.load(I64, SOFT_KEPT) + 1);
        f.h("gc.mark", &[referent]);
        f.ret_void()
    });
    // A constant outside the heap is always reachable.
    let offset = referent.bitcast(I64) - f.addr(HEAP).bitcast(I64);
    f.if_(offset.uge(pages(f) << PAGE_SHIFT), || f.ret_void());
    f.if_((referent.load(I64, 0) & 1).ne(0), || f.ret_void());
    let link = p.offset(layout.load(I64, 8));
    f.if_(link.load(Ptr, 0).ne(0), || f.ret_void());
    let head = refs.load(Ptr, DISCOVERED);
    link.store(0, f.select(head.eq(0), p, head));
    refs.store(DISCOVERED, p);
    f.ret_void()
}

/// After the marking: clears the referents of the references found that
/// are still not marked, and moves those that have a queue to the list
/// of the references to enqueue. The links of the others are null again.
fn clear_references(f: &Fb) {
    let (layout, refs) = (f.addr(LAYOUT), f.addr(REFS));
    let (referent_at, link_at, queue_at) = (layout.load(I64, 0), layout.load(I64, 8), layout.load(I64, 16));
    let null_queue = layout.load(I64, 24);
    let r = f.var_of(refs.load(Ptr, DISCOVERED));
    refs.store(DISCOVERED, f.null());
    let pending = f.var_of(refs.load(Ptr, PENDING));
    f.while_(
        || r.get().ne(0),
        || {
            let p = r.get();
            let link = p.offset(link_at);
            let next = link.load(Ptr, 0);
            r.set(f.select(next.eq(p), f.null(), next));
            link.store(0, f.null());
            let slot = p.offset(referent_at);
            f.if_((slot.load(Ptr, 0).load(I64, 0) & 1).ne(0), || f.continue_());
            slot.store(0, f.null());
            // The header of the queue carries its mark.
            let queue = p.offset(queue_at).load(Ptr, 0);
            f.if_(queue.eq(0), || f.continue_());
            f.if_((queue.load(I64, 0) & -2).eq(null_queue), || f.continue_());
            link.store(0, f.select(pending.get().eq(0), p, pending.get()));
            pending.set(p);
        },
    );
    refs.store(PENDING, pending.get());
    f.ret_void();
}

/// `jvm.ref.drain`: gives the references the collector cleared to their
/// queues, in the thread that calls it (see the module).
fn drain_references(f: &Fb) {
    const QUEUE: &str = "java/lang/ref/ReferenceQueue";
    memory(f);
    let refs = f.addr(REFS);
    if f.w.threads {
        f.h("gc.lock", &[]);
    }
    let r = f.var_of(refs.load(Ptr, PENDING));
    refs.store(PENDING, f.null());
    if f.w.threads {
        f.h("gc.unlock", &[]);
    }
    f.while_(
        || r.get().ne(0),
        || {
            let p = r.get();
            let next = f.get(p, REFERENCE, "discovered");
            f.put(p, REFERENCE, "discovered", f.null());
            r.set(f.select(next.eq(p), f.null(), next));
            let queue = f.get(p, REFERENCE, "queue");
            f.if_(queue.ne(0), || {
                f.vcall(QUEUE, "enqueue", "(Ljava/lang/ref/Reference;)Z", &[queue, p]);
            });
        },
    );
    f.ret_void();
}

/// In `System.gc()` and `Runtime.gc()`, after the collection: gives the
/// references it cleared to their queues, if the program has references.
pub(crate) fn after_collection(f: &Fb) {
    let drain = f.addr(DRAIN).load(Ptr, 0);
    f.if_(drain.ne(0), || {
        f.jcall_ind(drain, &[], None);
    });
}

/// Scans the objects that wait in the stack until it is empty.
fn drain(f: &Fb) {
    let state = f.addr(STATE);
    f.loop_(|| {
        let sp = state.load(I64, SP);
        f.if_(sp.eq(0), || f.ret_void());
        state.store(SP, sp - 1);
        f.h("gc.scan", &[f.addr(MARKS).offset((sp - 1) << 3).load(Ptr, 0)]);
    });
    f.trap();
}

/// Calls `object(address)` for every cell, in use or not, and for the
/// run that starts at the page `page`, whose kind is `kind`.
fn each_object<'a>(f: &'a Fb<'a>, page: V<'a>, kind: V<'a>, object: impl Fn(V<'a>)) {
    let start = page_address(f, page);
    f.if_else(
        kind.eq(RUN),
        || object(start),
        || {
            f.if_(kind.ugt(RUN_MORE), || {
                let at = f.var_of(f.i64(0));
                f.while_(
                    || (at.get() + kind).sle(PAGE),
                    || {
                        let cell = start.offset(at.get());
                        at.set(at.get() + kind);
                        object(cell);
                    },
                );
            });
        },
    );
}

/// In a walk of the pages: goes from the first page never used to the
/// first page after them.
fn skip_unused<'a>(f: &'a Fb<'a>, page: crate::emit::Var<'a>) {
    let state = f.addr(STATE);
    let high = state.load(I64, HIGH);
    f.if_(page.get().sge(state.load(I64, LOW)) & page.get().slt(high), || {
        page.set(high);
        f.continue_()
    });
}

/// After the stack of marked objects overflowed: scans again every
/// marked object of the heap, which marks what was left behind.
fn rescan(f: &Fb) {
    let page = f.var(I64);
    f.while_(
        || page.get().slt(pages(f)),
        || {
            skip_unused(f, page);
            let kind = page_entry(f, page.get()).load(I32, 0).zext(I64);
            each_object(f, page.get(), kind, |cell| {
                f.if_((cell.load(I64, 0) & 1).ne(0), || {
                    f.h("gc.scan", &[cell]);
                    f.h("gc.drain", &[]);
                });
            });
            page.add(1);
        },
    );
    f.ret_void();
}

/// `(memory, bytes)`: fills with zeros; `bytes` is a multiple of 8.
fn clear(f: &Fb) {
    let (p, n) = (f.param(0), f.param(1));
    let i = f.var(I64);
    f.while_(
        || i.get().slt(n),
        || {
            p.offset(i.get()).store(0, f.i64(0));
            i.add(8);
        },
    );
    f.ret_void();
}

/// Frees what is not marked and takes the marks off.
fn sweep(f: &Fb) {
    let state = f.addr(STATE);
    let lists = SIZES.len() as i64;
    // The last cell of each list: the lists are in the order of the
    // addresses, so that the cells of the first pages are taken first and
    // the last pages can empty.
    let tails = f.slot(8 * SIZES.len() as u32, 8);
    let i = f.var(I64);
    f.while_(
        || i.get().slt(lists),
        || {
            state.offset(i.get() << 3).store(LISTS, f.null());
            state.offset(i.get() << 3).store(GIVEN, f.i64(0));
            tails.offset(i.get() << 3).store(0, f.null());
            i.add(1);
        },
    );
    state.store(GIVEN + 8 * SIZES.len() as i32, f.i64(0));
    // Pages in use, free pages, and the bytes of the objects.
    let (used, freed, live_bytes) = (f.var(I64), f.var(I64), f.var(I64));
    let page = f.var(I64);
    f.while_(
        || page.get().slt(pages(f)),
        || {
            skip_unused(f, page);
            let entry = page_entry(f, page.get());
            let kind = entry.load(I32, 0).zext(I64);
            let start = page_address(f, page.get());
            f.if_(kind.eq(FREE), || {
                freed.add(1);
                page.add(1);
                f.continue_()
            });
            f.if_(kind.eq(RUN), || {
                let n = entry.load(I32, 4).zext(I64);
                let header = start.load(I64, 0);
                f.if_else(
                    (header & 1).ne(0),
                    || {
                        start.store(0, header & -2);
                        used.set(used.get() + n);
                        live_bytes.set(live_bytes.get() + (n << PAGE_SHIFT));
                    },
                    || {
                        f.h("gc.clear", &[start, n << PAGE_SHIFT]);
                        f.h("gc.clear", &[entry, n << 3]);
                        freed.set(freed.get() + n);
                    },
                );
                page.set(page.get() + n);
                f.continue_()
            });
            // A page of cells: the free ones are linked, first to last.
            let (first, last, live) = (f.var_of(f.null()), f.var_of(f.null()), f.var_of(f.i64(0)));
            let at = f.var_of(f.i64(0));
            f.while_(
                || (at.get() + kind).sle(PAGE),
                || {
                    let cell = start.offset(at.get());
                    at.set(at.get() + kind);
                    let header = cell.load(I64, 0);
                    f.if_((header & 1).ne(0), || {
                        cell.store(0, header & -2);
                        live.add(1);
                        f.continue_()
                    });
                    f.if_(header.ne(0), || {
                        f.h("gc.clear", &[cell, kind]);
                    });
                    cell.store(8, f.null());
                    f.if_else(first.get().eq(0), || first.set(cell), || last.get().store(8, cell));
                    last.set(cell);
                },
            );
            f.if_else(
                live.get().eq(0),
                || {
                    // No object left: the links go, the page is free.
                    let cell = f.var_of(first.get());
                    f.while_(
                        || cell.get().ne(0),
                        || {
                            let next = cell.get().load(Ptr, 8);
                            cell.get().store(8, f.null());
                            cell.set(next);
                        },
                    );
                    entry.store(0, f.i32(FREE));
                    freed.add(1);
                },
                || {
                    used.add(1);
                    live_bytes.set(live_bytes.get() + live.get() * kind);
                    f.if_(first.get().ne(0), || {
                        let class = f.addr(CLASSES).offset((kind - 1).lshr(4)).load(I8, 0).zext(I64);
                        let cells = f.i64(PAGE).udiv(kind) - live.get();
                        let list = state.offset(class << 3);
                        list.store(GIVEN, list.load(I64, GIVEN) + cells * kind);
                        let tail = tails.offset(class << 3);
                        let before = tail.load(Ptr, 0);
                        f.if_else(before.eq(0), || list.store(LISTS, first.get()), || before.store(8, first.get()));
                        tail.store(0, last.get());
                    });
                },
            );
            page.add(1);
        },
    );
    // The free pages next to those never used are as good as them.
    let (low, high) = (f.var_of(state.load(I64, LOW)), f.var_of(state.load(I64, HIGH)));
    f.while_(
        || {
            let at = f.select(low.get().sgt(0), low.get() - 1, f.i64(0));
            low.get().sgt(0) & page_entry(f, at).load(I32, 0).eq(FREE)
        },
        || {
            low.add(-1);
            freed.add(-1);
        },
    );
    let last = pages(f) - 1;
    f.while_(
        || {
            let at = f.select(high.get().sgt(last), f.i64(last.max(0)), high.get());
            high.get().sle(last) & page_entry(f, at).load(I32, 0).eq(FREE)
        },
        || {
            high.add(1);
            freed.add(-1);
        },
    );
    state.store(LOW, low.get());
    state.store(HIGH, high.get());
    state.store(USED, used.get());
    state.store(FREED, freed.get());
    state.store(CURSOR, f.i64(0));
    state.store(HIGH_CURSOR, high.get());
    // The next collection. The heap should stay within twice what the
    // objects fill (or that and the least growth): beyond, a size that was
    // given half as much collects before it takes a page, and every size
    // does when as many pages again were taken.
    let total = f.i64(pages(f));
    let least = f.i64(least_threshold(f));
    let filled = (live_bytes.get() + (PAGE - 1)).lshr(PAGE_SHIFT);
    let growth = f.select(filled.slt(least), least, filled);
    let (target, more) = (filled + growth, used.get() + growth);
    let soft = f.select(target.sgt(used.get()), target, used.get());
    let hard = f.select(target.sgt(more), target, more);
    state.store(SOFT, f.select(soft.sgt(total), total, soft));
    state.store(THRESHOLD, f.select(hard.sgt(total), total, hard));
    state.store(QUOTA, growth << (PAGE_SHIFT - 1));
    f.ret_void();
}

/// The layout of the references, and what `System.gc()` calls after a
/// collection: see [`LAYOUT`] and [`DRAIN`].
fn references(w: &World<'_>, functions: &[Function]) {
    let mut layout = vec![0; 32];
    let mut relocs = vec![];
    if let Some(reference) = w.loaded(REFERENCE) {
        for (at, name) in [(0, REFERENT), (8, "discovered"), (16, "queue")] {
            let offset = reference.field(name).expect("a field of java.lang.ref.Reference").offset;
            bytes::put_u64(w.order(), &mut layout, at, offset as u64);
        }
        if let Some(null) = w.loaded("java/lang/ref/ReferenceQueue$Null") {
            relocs.push(Reloc { offset: 24, symbol: null.symbol(), addend: 0, form: RelocForm::Abs64 });
        }
    }
    w.add_data(Data {
        name: LAYOUT.into(),
        linkage: Linkage::Local,
        writable: false,
        align: 8,
        bytes: layout,
        zeros: 0,
        section: None,
        relocs,
    });
    let drain = "jvm.ref.drain";
    let relocs = if functions.iter().any(|f| f.name == drain) {
        vec![Reloc { offset: 0, symbol: drain.into(), addend: 0, form: RelocForm::Abs64 }]
    } else {
        vec![]
    };
    w.add_data(Data {
        name: DRAIN.into(),
        linkage: Linkage::Local,
        writable: false,
        align: 8,
        bytes: vec![0; 8],
        zeros: 0,
        section: None,
        relocs,
    });
}

/// Finishes the module of a program that allocates: the table of the
/// static roots, and the roots of every function (see `roots`).
pub(crate) fn finish(w: &World<'_>, functions: &mut [Function]) -> Result<(), crate::Error> {
    if !w.has_data(HEAP) {
        return Ok(());
    }
    // The static roots.
    let runs = w.static_roots();
    let mut table = vec![];
    let mut relocs = vec![];
    bytes::u64(w.order(), &mut table, runs.len() as u64);
    for (symbol, offset, count) in runs {
        relocs.push(Reloc { offset: table.len() as u32, symbol, addend: offset as i64, form: RelocForm::Abs64 });
        bytes::u64(w.order(), &mut table, 0);
        bytes::u64(w.order(), &mut table, count as u64);
    }
    w.add_data(Data {
        name: STATICS.into(),
        linkage: Linkage::Local,
        writable: false,
        align: 8,
        bytes: table,
        zeros: 0,
        section: None,
        relocs,
    });
    references(w, functions);

    // The functions that may collect: those that call one that may. A
    // call through a table of methods may reach every function that
    // implements the method; another call through an address, anything.
    // The functions that keep the collector away are left as they are
    // too, and to call them is not to collect.
    let quiet: HashSet<String> = (functions.iter())
        .filter_map(|f| f.name.strip_suffix(QUIET_BODY).filter(|outer| outer.starts_with("jvm.")).map(str::to_string))
        .collect();
    let threads: &[&str] = if w.threads { &crate::threads::SAFEPOINTS } else { &[] };
    let is_safepoint = |name: &str| SAFEPOINTS.contains(&name) || threads.contains(&name);
    // With threads, `main` sets the thread pointer the roots are found
    // from, and only calls the function that runs the program.
    let own = |name: &str| {
        name.starts_with("jvm.gc.") || is_safepoint(name) || quiet.contains(name) || w.threads && name == "main"
    };
    let index: HashMap<&str, usize> = functions.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
    let mut implementations: HashMap<String, Vec<usize>> = HashMap::new();
    let virtuals: Vec<HashMap<Value, String>> =
        functions.iter().map(|f| w.virtual_calls(&f.name).into_iter().collect()).collect();
    for end in virtuals.iter().flat_map(|v| v.values()) {
        implementations
            .entry(end.clone())
            .or_insert_with(|| (0..functions.len()).filter(|&i| functions[i].name.ends_with(end.as_str())).collect());
    }
    let mut callers: Vec<Vec<usize>> = vec![vec![]; functions.len()];
    let mut may: Vec<bool> = functions.iter().map(|f| is_safepoint(&f.name)).collect();
    for (i, f) in functions.iter().enumerate() {
        if own(&f.name) {
            continue;
        }
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            match f.inst(v) {
                Inst::Call(name, ..) if !quiet.contains(name.as_str()) => {
                    if let Some(&j) = index.get(name.as_str()) {
                        callers[j].push(i);
                    }
                }
                Inst::CallInd(..) => match virtuals[i].get(&v) {
                    Some(end) => implementations[end].iter().for_each(|&j| callers[j].push(i)),
                    None => may[i] = true,
                },
                _ => {}
            }
        }
    }
    let mut work: Vec<usize> = (0..functions.len()).filter(|&i| may[i]).collect();
    while let Some(j) = work.pop() {
        for &i in &callers[j] {
            if !std::mem::replace(&mut may[i], true) {
                work.push(i);
            }
        }
    }
    let collecting: HashSet<&str> =
        functions.iter().zip(&may).filter(|(_, m)| **m).map(|(f, _)| f.name.as_str()).collect();
    let collects: HashMap<&str, bool> =
        (implementations.iter()).map(|(end, targets)| (end.as_str(), targets.iter().any(|&j| may[j]))).collect();
    // The safepoints of each function, then the roots.
    let safepoints: Vec<HashSet<Value>> = (functions.iter().enumerate())
        .map(|(i, f)| {
            let is = |v: &Value| match f.inst(*v) {
                Inst::Call(name, ..) => collecting.contains(name.as_str()),
                Inst::CallInd(..) => virtuals[i].get(v).is_none_or(|end| collects[end.as_str()]),
                _ => false,
            };
            f.blocks.iter().flat_map(|b| &b.insts).copied().filter(is).collect()
        })
        .collect();
    for ((f, _), safepoints) in
        functions.iter_mut().zip(&may).zip(&safepoints).filter(|((f, m), _)| **m && !own(&f.name))
    {
        let safepoint = |v: Value, _: &Inst| safepoints.contains(&v);
        let exceptions = w.exception_values(&f.name);
        let config = roots::Config {
            safepoint: &safepoint,
            limit: ROOT_BYTES - ROOT_MARGIN,
            fault: w.options.gc_fault,
            exceptions: &exceptions,
            threads: w.threads,
        };
        let frame = roots::insert(f, &config).map_err(crate::Error::new)?;
        if frame as u64 * 8 > ROOT_MARGIN {
            return Err(crate::Error::new(format!("{}: {frame} references are live at once, too many", f.name)));
        }
    }
    Ok(())
}
