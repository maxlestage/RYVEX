//! The bytes of the data objects the module holds.
//!
//! Every value of more than one byte that the code reads back with a
//! load of its width (the fields of class descriptors, tables, the
//! `char`s of string constants) is written here, in the byte order of
//! the target ([`crate::Options::byte_order`]). The code itself reads
//! and writes memory with loads and stores of one width for one place,
//! so that nothing else depends on the order.

use ryvex_ir::ByteOrder;

/// Writes the low `N` bytes of `x` at `at`.
fn put<const N: usize>(order: ByteOrder, bytes: &mut [u8], at: usize, x: u64) {
    let le = x.to_le_bytes();
    for i in 0..N {
        bytes[at + i] = if order == ByteOrder::Big { le[N - 1 - i] } else { le[i] };
    }
}

fn push<const N: usize>(order: ByteOrder, bytes: &mut Vec<u8>, x: u64) {
    let at = bytes.len();
    bytes.resize(at + N, 0);
    put::<N>(order, bytes, at, x);
}

pub(crate) fn u16(order: ByteOrder, bytes: &mut Vec<u8>, x: u16) {
    push::<2>(order, bytes, x as u64)
}

pub(crate) fn u32(order: ByteOrder, bytes: &mut Vec<u8>, x: u32) {
    push::<4>(order, bytes, x as u64)
}

pub(crate) fn u64(order: ByteOrder, bytes: &mut Vec<u8>, x: u64) {
    push::<8>(order, bytes, x)
}

pub(crate) fn put_u32(order: ByteOrder, bytes: &mut [u8], at: usize, x: u32) {
    put::<4>(order, bytes, at, x as u64)
}

pub(crate) fn put_u64(order: ByteOrder, bytes: &mut [u8], at: usize, x: u64) {
    put::<8>(order, bytes, at, x)
}

/// Writes the low `size` bytes of `x` (1, 2, 4 or 8) at `at`.
pub(crate) fn put_sized(order: ByteOrder, bytes: &mut [u8], at: usize, size: usize, x: u64) {
    match size {
        1 => bytes[at] = x as u8,
        2 => put::<2>(order, bytes, at, x),
        4 => put::<4>(order, bytes, at, x),
        _ => put::<8>(order, bytes, at, x),
    }
}
