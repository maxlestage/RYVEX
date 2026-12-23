//! A library that uses what the standard library has for threads, built with
//! `panic=unwind`: rustc writes its LLVM IR, RYVEX compiles it, and rustc
//! links the object with `threads_main.rs` and the standard library of the
//! target. Threads and scoped threads, `thread_local!` with and without a
//! destructor, channels, locks, atomics of every width, `HashMap` with its
//! random keys, a panic in a thread: what it prints depends neither on the
//! order of the threads nor on the target.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{
    AtomicBool, AtomicI8, AtomicI32, AtomicPtr, AtomicU16, AtomicU64, AtomicUsize, Ordering, fence,
};
use std::sync::{Arc, Barrier, Condvar, Mutex, Once, OnceLock, RwLock, mpsc};
use std::thread;
use std::time::Duration;

/// The sum of the numbers in the lists of [`Traced`] that were dropped.
static DROPPED: AtomicUsize = AtomicUsize::new(0);
static STARTED: Once = Once::new();
static TABLE: OnceLock<HashMap<String, usize>> = OnceLock::new();

struct Traced(RefCell<Vec<u32>>);

impl Drop for Traced {
    fn drop(&mut self) {
        DROPPED.fetch_add(self.0.borrow().iter().sum::<u32>() as usize, Ordering::SeqCst);
    }
}

thread_local! {
    static DEPTH: Cell<u32> = const { Cell::new(3) };
    static WIDE: Cell<u128> = const { Cell::new(1 << 100) };
    static SEEN: Traced = Traced(RefCell::new(vec![1]));
    static WORDS: RefCell<HashMap<String, usize>> = RefCell::new(HashMap::new());
}

fn descend(n: u32) -> u32 {
    if n == 0 {
        return DEPTH.get();
    }
    DEPTH.set(DEPTH.get() + n);
    descend(n - 1)
}

fn locals() {
    let handles: Vec<_> = (0..6u32)
        .map(|i| {
            thread::spawn(move || {
                SEEN.with(|s| s.0.borrow_mut().push(10 * i));
                WIDE.set(WIDE.get() + i as u128);
                WORDS.with_borrow_mut(|w| {
                    for word in "a rose is a rose is a rose".split(' ') {
                        *w.entry(word.to_string()).or_default() += i as usize;
                    }
                });
                let roses = WORDS.with_borrow(|w| w["rose"]);
                (descend(i), roses, WIDE.get() - (1 << 100))
            })
        })
        .collect();
    for h in handles {
        println!("locals: {:?}", h.join().unwrap());
    }
    println!("here: {} {} {}", DEPTH.get(), WORDS.with_borrow(|w| w.len()), WIDE.get() >> 100);
    println!("dropped: {}", DROPPED.load(Ordering::SeqCst));
}

fn channels() {
    let (send, receive) = mpsc::channel::<(usize, String)>();
    for id in 0..4 {
        let send = send.clone();
        thread::Builder::new()
            .name(format!("worker {id}"))
            .spawn(move || {
                for n in 0..50 {
                    let name = thread::current().name().unwrap_or("none").to_string();
                    send.send((id * 1000 + n, name)).unwrap();
                }
            })
            .unwrap();
    }
    drop(send);
    let mut all: Vec<_> = receive.iter().collect();
    all.sort();
    let sum: usize = all.iter().map(|(n, _)| n).sum();
    println!("channel: {} {sum} {:?} {:?}", all.len(), all[0], all[199]);

    let (send, receive) = mpsc::sync_channel::<u64>(2);
    let sender = thread::spawn(move || (1..=1000).map(|n| send.send(n * n)).filter(Result::is_ok).count());
    let received: u64 = receive.iter().take(100).sum();
    drop(receive);
    println!("bounded: {received} {}", sender.join().unwrap() >= 100);
    let (_kept, never) = mpsc::channel::<()>();
    println!("late: {:?}", never.recv_timeout(Duration::from_millis(5)));
}

fn locks() {
    let shared = Arc::new((Mutex::new(vec![0u32; 4]), Condvar::new(), RwLock::new(0i64), Barrier::new(4)));
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let shared = Arc::clone(&shared);
            thread::spawn(move || {
                let (turns, changed, total, barrier) = &*shared;
                STARTED.call_once(|| println!("once"));
                let first = barrier.wait().is_leader() as u32;
                for round in 0..100 {
                    let mut t = changed.wait_while(turns.lock().unwrap(), |t| t[(i + 3) % 4] < t[i]).unwrap();
                    t[i] += 1;
                    drop(t);
                    changed.notify_all();
                    *total.write().unwrap() += round * i as i64;
                }
                first
            })
        })
        .collect();
    let leaders: u32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    println!("locks: {:?} {} {leaders}", shared.0.lock().unwrap(), shared.2.read().unwrap());
}

fn atomics() {
    static BYTE: AtomicI8 = AtomicI8::new(0);
    static HALF: AtomicU16 = AtomicU16::new(0xff00);
    static WORD: AtomicI32 = AtomicI32::new(i32::MIN);
    static LONG: AtomicU64 = AtomicU64::new(0);
    static STACK: AtomicPtr<Node> = AtomicPtr::new(std::ptr::null_mut());
    static OPEN: AtomicBool = AtomicBool::new(false);
    struct Node(u64, *mut Node);
    thread::scope(|s| {
        for i in 0..4u64 {
            s.spawn(move || {
                while !OPEN.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                for n in 0..500u64 {
                    BYTE.fetch_add(1, Ordering::Relaxed);
                    HALF.fetch_xor(1 << (n % 8), Ordering::AcqRel);
                    WORD.fetch_max((i * n) as i32, Ordering::SeqCst);
                    let mut old = LONG.load(Ordering::Relaxed);
                    while let Err(now) = LONG.compare_exchange_weak(old, old + n, Ordering::AcqRel, Ordering::Relaxed) {
                        old = now;
                    }
                    if n % 100 == 0 {
                        let node = Box::into_raw(Box::new(Node(n + i, std::ptr::null_mut())));
                        let mut top = STACK.load(Ordering::Acquire);
                        loop {
                            unsafe { (*node).1 = top };
                            match STACK.compare_exchange(top, node, Ordering::Release, Ordering::Acquire) {
                                Ok(_) => break,
                                Err(now) => top = now,
                            }
                        }
                    }
                }
            });
        }
        OPEN.store(true, Ordering::Release);
    });
    fence(Ordering::SeqCst);
    let (mut top, mut sum) = (STACK.swap(std::ptr::null_mut(), Ordering::AcqRel), 0);
    while !top.is_null() {
        let node = unsafe { Box::from_raw(top) };
        sum += node.0;
        top = node.1;
    }
    println!(
        "atomics: {} {:#x} {} {} {sum}",
        BYTE.load(Ordering::Relaxed),
        HALF.load(Ordering::Relaxed),
        WORD.load(Ordering::Relaxed),
        LONG.load(Ordering::Relaxed)
    );
}

fn maps() {
    let table = TABLE.get_or_init(|| (0..1000).map(|n| (format!("key {n}"), n * 3)).collect());
    let found: usize = (0..1200).filter_map(|n| table.get(&format!("key {n}"))).sum();
    let mut set: HashSet<(i32, char)> = (0..100).map(|n| (n % 10, (b'a' + (n % 7) as u8) as char)).collect();
    set.retain(|(n, _)| n % 2 == 0);
    let mut left: Vec<_> = set.into_iter().collect();
    left.sort();
    println!("maps: {} {found} {} {:?}", table.len(), left.len(), &left[..3]);
}

fn panics() {
    let (kept, traced) = (Arc::new(Mutex::new(5)), Traced(RefCell::new(vec![1000])));
    let before = DROPPED.load(Ordering::SeqCst);
    let held = Arc::clone(&kept);
    let failed = thread::spawn(move || {
        let _held = (held.lock().unwrap(), traced);
        let empty: Vec<i32> = DEPTH.with(|_| vec![]);
        empty[DEPTH.get() as usize]
    })
    .join();
    let text = failed.unwrap_err().downcast_ref::<String>().cloned();
    println!("joined: {text:?} {}", kept.is_poisoned());
    println!("dropped: {}", DROPPED.load(Ordering::SeqCst) - before);
    let caught = panic::catch_unwind(AssertUnwindSafe(|| {
        thread::scope(|s| {
            s.spawn(|| panic!("in a scope"));
        })
    }));
    println!("scope: {:?}", caught.unwrap_err().downcast_ref::<&str>());
}

#[unsafe(no_mangle)]
pub extern "C" fn ryvex_entry() -> i32 {
    // The default hook writes the address of a thread, which changes.
    panic::set_hook(Box::new(|p| println!("panic at line {}", p.location().map_or(0, |l| l.line()))));
    locals();
    channels();
    locks();
    atomics();
    maps();
    panics();
    0
}
