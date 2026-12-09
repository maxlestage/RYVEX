//! The program around `library.rs`: rustc compiles and links it, with the
//! object of `library.rs` that RYVEX (or rustc, for the reference) compiled.

unsafe extern "C" {
    fn ryvex_entry() -> i32;
}

fn main() {
    std::process::exit(unsafe { ryvex_entry() })
}
