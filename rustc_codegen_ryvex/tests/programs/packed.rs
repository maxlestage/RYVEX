//! Packed structures: integers, floats, pointers, slices, 128-bit integers
//! and enums at odd offsets, read and written in place, through references
//! to the structure, copied whole, in arrays, passed and returned by value,
//! and through raw pointers with read_unaligned and write_unaligned.
use std::hint::black_box;
use std::ptr::{addr_of, addr_of_mut};

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Packed {
    tag: u8,
    half: u16,
    word: u32,
    long: u64,
    real: f64,
    single: f32,
    small: i16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Odd {
    pad: u8,
    wide: u128,
    opt: Option<u32>,
    name: &'static str,
    ptr: *const u8,
    pair: (u32, u16),
    arr: [u32; 3],
}

#[repr(C, packed(2))]
#[derive(Clone, Copy)]
struct Two {
    a: u8,
    b: u32,
    c: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Aligned {
    x: u32,
    y: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Holds {
    first: u8,
    inner: Aligned,
    last: u16,
}

fn show(p: &Packed) -> String {
    let (tag, half, word, long, real, single, small) = (p.tag, p.half, p.word, p.long, p.real, p.single, p.small);
    format!("{tag} {half:#x} {word:#x} {long:#x} {real} {single} {small}")
}

#[inline(never)]
fn bump(mut p: Packed) -> Packed {
    p.half = p.half.wrapping_add(1);
    p.word = p.word.rotate_left(4);
    p.long ^= 0xff00_ff00_ff00_ff00;
    p.real *= 2.5;
    p.single -= 0.25;
    p.small = -p.small;
    p
}

#[inline(never)]
fn sum(ps: &[Packed]) -> u64 {
    ps.iter().map(|p| p.half as u64 + p.word as u64 + p.long).fold(0, u64::wrapping_add)
}

#[inline(never)]
fn by_ref(p: &mut Packed, k: u32) {
    p.word = p.word.wrapping_mul(k);
    p.long = p.long.wrapping_add(k as u64);
    p.half += 3;
}

#[inline(never)]
fn takes_u128(x: u128) -> u128 {
    x.wrapping_mul(3) + 1
}

#[inline(never)]
fn takes_aligned(a: Aligned) -> u64 {
    a.x as u64 * 1000 + a.y
}

fn main() {
    let mut p = Packed {
        tag: 7,
        half: 0x1234,
        word: 0xdead_beef,
        long: 0x0123_4567_89ab_cdef,
        real: 3.25,
        single: 1.5,
        small: -42,
    };
    println!("size {} align {}", size_of::<Packed>(), align_of::<Packed>());
    println!("{}", show(&p));
    p = bump(black_box(p));
    println!("{}", show(&p));
    by_ref(&mut p, 5);
    println!("{}", show(&p));
    p.long += 1;
    p.word -= 1;
    p.real += 0.5;
    println!("{}", show(&p));

    // Through raw pointers to the fields.
    let w = addr_of!(p.word);
    let l = addr_of_mut!(p.long);
    let r = addr_of!(p.real);
    unsafe {
        println!("raw {:#x} {:#x} {}", w.read_unaligned(), l.read_unaligned(), r.read_unaligned());
        l.write_unaligned(0x1111_2222_3333_4444);
        addr_of_mut!(p.single).write_unaligned(-8.0);
    }
    println!("{}", show(&p));

    // Arrays of packed structures: every other one at an odd address.
    let mut arr = [p; 5];
    for (i, q) in arr.iter_mut().enumerate() {
        q.tag = i as u8;
        q.half = (i * 1000) as u16;
        q.word = (i as u32) << 20;
        q.long = (i as u64) << 40 | 0xabc;
    }
    println!("sum {:#x}", sum(black_box(&arr)));
    let i = black_box(3);
    arr[i].word += 9;
    println!("{}", show(&arr[i]));
    let copy = arr[black_box(1)];
    println!("{}", show(&copy));

    // A byte buffer read at every offset.
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i * 37 + 11) as u8;
    }
    let base = bytes.as_ptr();
    let mut total = 0u64;
    for off in 0..8 {
        unsafe {
            let x = (base.add(off) as *const u64).read_unaligned();
            let y = (base.add(off + 1) as *const u32).read_unaligned();
            let z = (base.add(off + 3) as *const u16).read_unaligned();
            let f = (base.add(off + 5) as *const f32).read_unaligned();
            total = total.wrapping_mul(31).wrapping_add(x ^ y as u64 ^ z as u64 ^ f.to_bits() as u64);
        }
    }
    println!("bytes {total:#x}");
    unsafe { (bytes.as_mut_ptr().add(5) as *mut u64).write_unaligned(0x0807_0605_0403_0201) };
    println!("{:?}", &bytes[..16]);

    // Pointers, slices, 128-bit integers and enums in a packed structure.
    static TEXT: [u8; 4] = *b"wxyz";
    let mut o = Odd {
        pad: 1,
        wide: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
        opt: Some(77),
        name: "packed",
        ptr: TEXT.as_ptr(),
        pair: (9, 10),
        arr: [100, 200, 300],
    };
    let o = black_box(&mut o);
    o.wide = o.wide.wrapping_add(0x1_0000_0000_0000_0001);
    let wide = o.wide;
    println!("wide {wide:#x} {:#x}", takes_u128(o.wide));
    let opt = o.opt;
    println!("opt {opt:?}");
    o.opt = None;
    let opt = o.opt;
    println!("opt {opt:?}");
    o.opt = Some(black_box(5));
    if let Some(v) = { o.opt } {
        println!("some {v}");
    }
    let name = o.name;
    println!("name {name} {}", name.len());
    o.name = "other";
    let name = o.name;
    println!("name {name}");
    println!("ptr {}", unsafe { *o.ptr.add(2) } as char);
    let pair = o.pair;
    println!("pair {pair:?}");
    o.pair.1 += 5;
    let pair = o.pair;
    println!("pair {pair:?}");
    let arr = o.arr;
    println!("arr {arr:?}");
    let j = black_box(2);
    o.arr[j] += 1;
    o.arr[0] = 5;
    let arr = o.arr;
    println!("arr {arr:?} {}", arr.iter().sum::<u32>());

    // packed(2).
    let mut t = Two { a: 1, b: 0x0102_0304, c: 0x0506_0708_090a_0b0c };
    t.b += 1;
    t.c = t.c.swap_bytes();
    let tt = black_box(t);
    let (a, b, c) = (tt.a, tt.b, tt.c);
    println!("two {a} {b:#x} {c:#x} size {}", size_of::<Two>());

    // An aligned structure in a packed one, copied out whole.
    let mut h = Holds { first: 1, inner: Aligned { x: 3, y: 4 }, last: 5 };
    h.inner = Aligned { x: black_box(30), y: 40 };
    let inner = h.inner;
    println!("holds {} {} {}", takes_aligned(inner), takes_aligned(black_box(h).inner), { h.last });
}
