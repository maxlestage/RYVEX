// The atomic operations of each size and order, and what the order of the
// whole program forbids: two threads that each write one place, then read
// the other, may not both read what was there before.
use std::hint::{black_box, spin_loop};
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize};
use std::sync::atomic::{Ordering::*, compiler_fence, fence};

macro_rules! sizes {
    ($($name:ident $atomic:ident $int:ident)*) => {$(
        #[inline(never)]
        fn $name(a: &$atomic, x: $int) -> [$int; 12] {
            let mut out = [0; 12];
            a.store(x, Relaxed);
            out[0] = a.fetch_add(3, Relaxed);
            out[1] = a.fetch_sub(5, Release);
            a.store(a.load(Acquire).wrapping_mul(7), Release);
            out[2] = a.swap(x, AcqRel);
            out[3] = a.fetch_and(0x5a, SeqCst);
            out[4] = a.fetch_or(0x21, Acquire);
            out[5] = a.fetch_xor(!0, Relaxed);
            out[6] = a.fetch_max(100, SeqCst);
            out[7] = a.fetch_min(x, SeqCst);
            out[8] = a.fetch_nand(0x33, AcqRel);
            a.store(9, SeqCst);
            out[9] = a.compare_exchange(8, 1, SeqCst, Relaxed).unwrap_or_else(|seen| seen.wrapping_add(50));
            out[10] = a.compare_exchange(9, x, Release, Acquire).unwrap();
            while a.compare_exchange_weak(x, x.wrapping_add(1), AcqRel, Acquire).is_err() {}
            out[11] = a.load(SeqCst);
            out
        }
    )*};
}
sizes!(bytes AtomicU8 u8  halves AtomicU16 u16  words AtomicU32 u32  doubles AtomicU64 u64  signed AtomicI8 i8);

#[inline(never)]
fn release(count: &AtomicUsize, freed: &mut u32) {
    if count.fetch_sub(1, Release) == 1 {
        fence(Acquire);
        *freed += 1;
    }
}

static X: AtomicU32 = AtomicU32::new(0);
static Y: AtomicU32 = AtomicU32::new(0);
static TURN: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

#[inline(never)]
fn write_then_read(mine: &AtomicU32, other: &AtomicU32) -> u32 {
    mine.store(1, SeqCst);
    other.load(SeqCst)
}

/// Until the other thread is there.
fn wait(turn: &AtomicUsize, at: usize) {
    let mut turns = 0;
    while turn.load(Acquire) < at {
        spin_loop();
        turns += 1;
        if turns % 1000 == 0 {
            std::thread::yield_now();
        }
    }
}

/// How many times both threads read 0.
fn both(turns: usize) -> usize {
    let side = |me: usize| {
        let (mine, other) = if me == 0 { (&X, &Y) } else { (&Y, &X) };
        let mut seen = Vec::with_capacity(turns);
        for turn in 1..=turns {
            mine.store(0, Relaxed);
            TURN[me].store(2 * turn - 1, Release);
            wait(&TURN[1 - me], 2 * turn - 1);
            seen.push(write_then_read(mine, other));
            TURN[me].store(2 * turn, Release);
            wait(&TURN[1 - me], 2 * turn);
        }
        seen
    };
    std::thread::scope(|s| {
        let other = s.spawn(|| side(1));
        let mine = side(0);
        let other = other.join().unwrap();
        mine.iter().zip(&other).filter(|(a, b)| **a == 0 && **b == 0).count()
    })
}

fn main() {
    for x in [0u64, 1, 77, 0x80, 0xff, 0xfffe, 0x8000_0000, u64::MAX] {
        println!("{:?}", bytes(&AtomicU8::new(1), black_box(x as u8)));
        println!("{:?}", halves(&AtomicU16::new(1), black_box(x as u16)));
        println!("{:?}", words(&AtomicU32::new(1), black_box(x as u32)));
        println!("{:?}", doubles(&AtomicU64::new(1), black_box(x)));
        println!("{:?}", signed(&AtomicI8::new(1), black_box(x as i8)));
    }
    let count = AtomicUsize::new(3);
    let mut freed = 0;
    for _ in 0..3 {
        release(&count, &mut freed);
    }
    let flag = AtomicBool::new(false);
    compiler_fence(SeqCst);
    fence(SeqCst);
    println!("{freed} {} {} {}", flag.swap(true, AcqRel), flag.fetch_and(false, SeqCst), flag.load(Relaxed));
    let mut place = 5;
    let p = AtomicPtr::new(std::ptr::null_mut());
    p.store(&mut place, Release);
    unsafe { *p.load(Acquire) += 1 };
    println!("{place} {}", p.swap(std::ptr::null_mut(), SeqCst).is_null());
    // Fewer turns on one processor, where a thread waits for its time.
    let turns = if std::thread::available_parallelism().map_or(1, |n| n.get()) > 1 { 20_000 } else { 200 };
    let zeros = both(turns);
    // An emulator of another processor may not keep a store before the load
    // after it (QEMU, of the `stlr` and `ldar` of AArch64, on x86-64).
    println!("both read 0: {}", if cfg!(target_arch = "x86_64") { zeros } else { 0 });
}
