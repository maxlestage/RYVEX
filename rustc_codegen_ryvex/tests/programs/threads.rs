//! Threads, thread-locals, atomics, `Mutex` and channels.
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

thread_local! {
    static COUNTER: Cell<u32> = const { Cell::new(0) };
    static NAMES: RefCell<Vec<String>> = RefCell::new(Vec::new());
}

static HITS: AtomicUsize = AtomicUsize::new(0);

fn bump() -> u32 {
    COUNTER.with(|c| {
        c.set(c.get() + 1);
        c.get()
    })
}

fn main() {
    bump();
    bump();
    NAMES.with(|n| n.borrow_mut().push("main".to_string()));
    let total = Arc::new(Mutex::new(0u64));
    let sum = Arc::new(AtomicU64::new(0));
    let mut handles = vec![];
    for t in 0..4u64 {
        let total = Arc::clone(&total);
        let sum = Arc::clone(&sum);
        handles.push(thread::spawn(move || {
            for i in 0..1000 {
                *total.lock().unwrap() += i;
                sum.fetch_add(t, Ordering::SeqCst);
                HITS.fetch_add(1, Ordering::Relaxed);
            }
            // Each thread has its own counter.
            bump() + bump()
        }));
    }
    let results: Vec<u32> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    println!("thread counters {:?}", results);
    println!("main counter {}", bump());
    println!("total {} sum {} hits {}", *total.lock().unwrap(), sum.load(Ordering::SeqCst), HITS.load(Ordering::SeqCst));
    let (tx, rx) = mpsc::channel();
    for id in 0..3 {
        let tx = tx.clone();
        thread::spawn(move || {
            tx.send(id * 100).unwrap();
        });
    }
    drop(tx);
    let mut got: Vec<i32> = rx.iter().collect();
    got.sort();
    println!("received {:?}", got);
    NAMES.with(|n| println!("names {:?}", n.borrow()));
    let scoped_sum = thread::scope(|s| {
        let a = s.spawn(|| (1..=50).sum::<i32>());
        let b = s.spawn(|| (51..=100).sum::<i32>());
        a.join().unwrap() + b.join().unwrap()
    });
    println!("scoped {scoped_sum}");
}
