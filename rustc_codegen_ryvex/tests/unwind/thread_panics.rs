//! Panics in threads: `join` gives the payload, the other threads go on, a
//! scope waits for all of them, a poisoned lock is seen by the next thread.
use std::panic;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

static DROPS: AtomicU32 = AtomicU32::new(0);

struct Counted;

impl Drop for Counted {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

fn work(n: u32) -> u32 {
    let _c = Counted;
    if n % 3 == 0 {
        panic!("worker {n} gives up");
    }
    (1..=n).sum()
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    let handles: Vec<_> = (0..6u32).map(|n| thread::spawn(move || work(n))).collect();
    for (n, h) in handles.into_iter().enumerate() {
        match h.join() {
            Ok(v) => println!("thread {n}: {v}"),
            Err(p) => println!("thread {n}: panicked with {:?}", p.downcast_ref::<String>()),
        }
    }
    println!("drops {}", DROPS.load(Ordering::SeqCst));

    // A lock poisoned by a thread that died with it.
    let shared = Arc::new(Mutex::new(vec![1, 2]));
    let other = Arc::clone(&shared);
    let r = thread::spawn(move || {
        let mut g = other.lock().unwrap();
        g.push(3);
        panic!("with the lock");
    })
    .join();
    println!("join is_err {}, poisoned {}", r.is_err(), shared.is_poisoned());
    let v = shared.lock().unwrap_or_else(|e| e.into_inner());
    println!("{v:?}");

    // A sender dropped by the unwinding of its thread ends the channel.
    let (tx, rx) = mpsc::channel();
    let t = thread::spawn(move || {
        for i in 0..5 {
            tx.send(i).unwrap();
            if i == 2 {
                panic!("sender stops");
            }
        }
    });
    let got: Vec<i32> = rx.iter().collect();
    println!("received {got:?}, sender panicked {}", t.join().is_err());

    // A scope joins every thread, then panics itself if one did.
    let r = panic::catch_unwind(|| {
        let mut data = [0u32; 4];
        thread::scope(|s| {
            for (i, slot) in data.iter_mut().enumerate() {
                s.spawn(move || {
                    *slot = work(i as u32 + 1);
                });
            }
        });
        data
    });
    println!("scope is_err {}", r.is_err());
    println!("drops {}", DROPS.load(Ordering::SeqCst));
}
