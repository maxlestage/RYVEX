// Two threads that hand a plain value over by turns: what is read after an
// `Acquire` load is what the other thread wrote, not what was read before.
// And the volatile accesses, each made whatever the ones around it say.
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, compiler_fence};
use std::thread;
use std::time::{Duration, Instant};

struct Shared {
    turn: AtomicU32,
    value: UnsafeCell<u32>,
}

unsafe impl Sync for Shared {}

static SHARED: Shared = Shared { turn: AtomicU32::new(0), value: UnsafeCell::new(1) };

// The value before the other thread had it, and after.
#[inline(never)]
fn around(me: u32, other: u32) -> (u32, u32) {
    let s = &SHARED;
    let before = unsafe { *s.value.get() };
    s.turn.store(other, Ordering::Release);
    while s.turn.load(Ordering::Acquire) != me {
        thread::yield_now();
    }
    (before, unsafe { *s.value.get() })
}

// Without a call in the loop, nothing but the atomics tells the two reads
// apart.
#[inline(never)]
fn around_spinning(me: u32, other: u32) -> (u32, u32) {
    let s = &SHARED;
    let before = unsafe { *s.value.get() };
    s.turn.store(other, Ordering::Release);
    while s.turn.load(Ordering::Acquire) != me {}
    (before, unsafe { *s.value.get() })
}

#[inline(never)]
unsafe fn volatile(p: *mut u32) -> u32 {
    unsafe {
        p.write_volatile(5);
        let a = p.read_volatile();
        compiler_fence(Ordering::SeqCst);
        p.write_volatile(a * 2);
        let pair = (p as *const (u16, u16)).read_volatile();
        let bytes = (p as *const u8).add(1) as *const u16;
        a * 1000 + p.read_volatile() + u32::from(pair.0) + u32::from(bytes.read_unaligned())
    }
}

// Two reads in a row of what another thread changes all the time: they
// differ sooner or later, unless one was made of the other.
#[inline(never)]
unsafe fn both_volatile(p: *const u32) -> (u32, u32) {
    unsafe { (p.read_volatile(), p.read_volatile()) }
}

#[inline(never)]
fn both_atomic(a: &AtomicU32) -> (u32, u32) {
    (a.load(Ordering::Acquire), a.load(Ordering::Acquire))
}

// A plain read on each side of an atomic one.
#[inline(never)]
unsafe fn both_sides(p: *const u32, turn: &AtomicU32) -> (u32, u32) {
    unsafe {
        let before = *p;
        if turn.load(Ordering::Acquire) == u32::MAX {
            return (0, 0);
        }
        (before, *p)
    }
}

fn differ(what: &str, read: impl Fn(&AtomicU32) -> (u32, u32)) {
    let (count, stop) = (AtomicU32::new(0), AtomicBool::new(false));
    thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                count.store(count.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
            }
        });
        let start = Instant::now();
        let mut seen = false;
        while !seen && start.elapsed() < Duration::from_secs(20) {
            seen = (0..1000).any(|_| {
                let (a, b) = read(&count);
                a != b
            });
        }
        stop.store(true, Ordering::Relaxed);
        println!("{what}: {seen}");
    });
}

fn main() {
    differ("volatile", |a| unsafe { both_volatile(a.as_ptr()) });
    differ("atomic", both_atomic);
    differ("around an atomic", |a| unsafe { both_sides(a.as_ptr(), &AtomicU32::new(0)) });
    let other = thread::spawn(|| {
        for _ in 0..8 {
            while SHARED.turn.load(Ordering::Acquire) != 1 {
                thread::yield_now();
            }
            unsafe { *SHARED.value.get() *= 3 };
            SHARED.turn.store(0, Ordering::Release);
        }
    });
    for n in 0..8 {
        println!("{:?}", if n % 2 == 0 { around(0, 1) } else { around_spinning(0, 1) });
    }
    other.join().unwrap();
    let mut x = 0;
    println!("{}", unsafe { volatile(&mut x) });
}
