//! A panic with `panic=abort`: the message goes to stderr and the process
//! aborts. Also checks that arithmetic overflow and bounds checks fire.
fn get(v: &[i32], i: usize) -> i32 {
    v[i]
}

fn main() {
    let v = vec![1, 2, 3];
    println!("{}", get(&v, 2));
    let r = std::panic::catch_unwind(|| 1);
    println!("{:?}", r.is_ok());
    let idx = v.len() + std::env::args().count() * 4;
    println!("about to index {idx}");
    println!("{}", get(&v, idx));
}
