//! Calls into the C library and callbacks from it: structs returned by
//! value, function pointers passed to `qsort`, variadic `printf` with
//! integers and doubles.
use std::ffi::{CStr, CString, c_char, c_int, c_void};

#[repr(C)]
#[derive(Debug)]
struct DivT {
    quot: c_int,
    rem: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct Pair {
    a: f64,
    b: i32,
}

unsafe extern "C" {
    fn div(num: c_int, den: c_int) -> DivT;
    fn qsort(base: *mut c_void, n: usize, size: usize, cmp: extern "C" fn(*const c_void, *const c_void) -> c_int);
    fn printf(fmt: *const c_char, ...) -> c_int;
    fn fflush(f: *mut c_void) -> c_int;
    fn strlen(s: *const c_char) -> usize;
    fn atoi(s: *const c_char) -> c_int;
}

extern "C" fn by_b_desc(x: *const c_void, y: *const c_void) -> c_int {
    let (x, y) = unsafe { (&*(x as *const Pair), &*(y as *const Pair)) };
    y.b - x.b
}

extern "C" fn scale(p: Pair, k: f64) -> Pair {
    Pair { a: p.a * k, b: p.b * 2 }
}

fn main() {
    let d = unsafe { div(47, 5) };
    println!("{:?}", d);
    let mut v = [Pair { a: 1.0, b: 3 }, Pair { a: 2.0, b: 9 }, Pair { a: 3.0, b: -1 }, Pair { a: 4.0, b: 5 }];
    unsafe { qsort(v.as_mut_ptr().cast(), v.len(), size_of::<Pair>(), by_b_desc) };
    println!("{:?}", v.iter().map(|p| p.b).collect::<Vec<_>>());
    let f: extern "C" fn(Pair, f64) -> Pair = scale;
    println!("{:?}", f(v[0], 0.5));
    let s = CString::new("12345").unwrap();
    println!("{} {}", unsafe { strlen(s.as_ptr()) }, unsafe { atoi(s.as_ptr()) });
    use std::io::Write;
    std::io::stdout().flush().unwrap();
    unsafe {
        printf(c"printf: %d %s %ld %c\n".as_ptr(), 42 as c_int, c"str".as_ptr(), -7i64, b'x' as c_int);
        // Doubles in vector registers (al counts them), then on the stack.
        printf(c"floats: %.3f %d %g\n".as_ptr(), 3.14159f64, 7 as c_int, -0.5f64);
        printf(
            c"ten: %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %s\n".as_ptr(),
            1.0f64,
            2.0f64,
            3.0f64,
            4.0f64,
            5.0f64,
            6.0f64,
            7.0f64,
            8.0f64,
            9.5f64,
            10.5f64,
            c"end".as_ptr(),
        );
        fflush(std::ptr::null_mut());
    }
    let back = unsafe { CStr::from_ptr(s.as_ptr()) };
    println!("{:?}", back.to_str());
}
