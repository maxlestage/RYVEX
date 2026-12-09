//! The bytes of the data objects the module holds.
//!
//! Every value of more than one byte that the code reads back with a
//! load of its width (the fields of class descriptors, tables, the
//! `char`s of string constants) is written here, in the byte order of
//! the target: little-endian for all the targets of today. A target of
//! the other order needs [`BIG_ENDIAN`] to become a parameter, and
//! nothing else.

/// The byte order of the target.
pub(crate) const BIG_ENDIAN: bool = false;

/// Writes the low `N` bytes of `x` at `at`.
fn put<const N: usize>(bytes: &mut [u8], at: usize, x: u64) {
    let le = x.to_le_bytes();
    for i in 0..N {
        bytes[at + i] = if BIG_ENDIAN { le[N - 1 - i] } else { le[i] };
    }
}

fn push<const N: usize>(bytes: &mut Vec<u8>, x: u64) {
    let at = bytes.len();
    bytes.resize(at + N, 0);
    put::<N>(bytes, at, x);
}

pub(crate) fn u16(bytes: &mut Vec<u8>, x: u16) {
    push::<2>(bytes, x as u64)
}

pub(crate) fn u32(bytes: &mut Vec<u8>, x: u32) {
    push::<4>(bytes, x as u64)
}

pub(crate) fn u64(bytes: &mut Vec<u8>, x: u64) {
    push::<8>(bytes, x)
}

pub(crate) fn put_u32(bytes: &mut [u8], at: usize, x: u32) {
    put::<4>(bytes, at, x as u64)
}

pub(crate) fn put_u64(bytes: &mut [u8], at: usize, x: u64) {
    put::<8>(bytes, at, x)
}

/// Writes the low `size` bytes of `x` (1, 2, 4 or 8) at `at`.
pub(crate) fn put_sized(bytes: &mut [u8], at: usize, size: usize, x: u64) {
    match size {
        1 => bytes[at] = x as u8,
        2 => put::<2>(bytes, at, x),
        4 => put::<4>(bytes, at, x),
        _ => put::<8>(bytes, at, x),
    }
}
