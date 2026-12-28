//! Loops that leave early, on what they read: a search in an array, or for
//! the first difference between two (`memchr`, `memcmp`).
//!
//! Such a loop writes nothing and computes nothing but its ways out. Several
//! turns are compared at once; the first turn that leaves, if any, and all
//! those after the vectors run in the loop as it was, which finds again what
//! the vectors found and leaves as it would: the vector loop only says where
//! to start it.
//!
//! # Why nothing is read that may not be
//!
//! A loop of `n` turns that leaves before the last one may be given an `n`
//! past the end of its array. The vector loop reads the bytes of one vector
//! at each turn, at an address that is a multiple of 16: no page starts
//! inside. One of these bytes at least is read by the loop as it was:
//!
//! - on the first turn, the address is that of the first element, rounded
//!   down. The elements before it in the vector are not looked at.
//! - on the others, no turn left in the lanes of the vectors before: the
//!   loop would run the turn of the first lane, and read its element. This
//!   asks that a turn makes all its loads before the first of its tests that
//!   may leave it, those of the number of turns aside: these pass for
//!   all the turns of the vectors.
//!
//! Two arrays are read so when the two addresses are as far from a multiple
//! of 16 one as the other: compared before the loop, which else runs as it
//! was. Two elements of one array beside one another (`a[i]` and `a[i + 1]`)
//! never are.

use super::Shape;
use super::deps::{Access, Deps};
use ryvex_ir::Value;

/// The bytes read at once.
pub(super) const CHUNK: u32 = 16;
/// The arrays read, at most.
const MAX_ARRAYS: usize = 3;

pub(super) struct Search {
    /// The conditions that leave the loop, when they hold or when they do
    /// not (`false`).
    pub leaves: Vec<(Value, bool)>,
    /// The accesses whose addresses are to be compared: of different arrays.
    pub arrays: Vec<Value>,
    /// The bytes of each element.
    pub bytes: u32,
}

impl Search {
    /// The search a loop makes, of whose ways out `counts` says which count
    /// the turns.
    pub(super) fn of(s: &Shape, deps: &Deps, counts: &[bool]) -> Result<Search, &'static str> {
        // Whether a turn may leave before it makes a load.
        let late = |v: Value| s.late.get(&v).is_some_and(|&n| counts[..n].contains(&false));
        // An element that the turn has read already may be read again.
        let again = |a: &Access| {
            let same = |b: &Access| b.bytes == a.bytes && a.first.minus(&b.first) == Some(0);
            deps.accesses.iter().any(|b| !late(b.inst) && same(b))
        };
        if deps.accesses.iter().any(|a| late(a.inst) && !again(a)) {
            return Err("a load that a turn may leave before");
        }
        let first = deps.accesses.first().ok_or("nothing to compute")?;
        let bytes = first.bytes;
        if bytes > 4 {
            return Err("a search in elements of 8 bytes");
        }
        let mut arrays = vec![first];
        if deps.accesses.iter().any(|a| a.store) {
            return Err("a search that writes");
        }
        for a in &deps.accesses {
            if a.bytes != bytes || a.grows() != bytes as i64 {
                return Err("a search that does not go from an element to the next");
            }
            let mut known = false;
            for b in &arrays {
                if let Some(d) = a.first.minus(&b.first) {
                    if d % CHUNK as i64 != 0 {
                        return Err("a search in elements beside one another");
                    }
                    known = true;
                }
            }
            if !known {
                arrays.push(a);
            }
        }
        if arrays.len() > MAX_ARRAYS {
            return Err("a search in too many arrays");
        }
        let arrays = arrays.iter().map(|a| a.inst).collect();
        let leaves = s.exits.iter().enumerate().filter(|e| !counts[e.0]).map(|(_, e)| (e.cond, !e.stay_true));
        let leaves = leaves.collect();
        Ok(Search { leaves, arrays, bytes })
    }

    /// The instructions before the vector loop and after it, about, besides
    /// those of every loop.
    pub(super) fn cost(&self) -> u64 {
        8 + 3 * (self.arrays.len() as u64 - 1) + 2 * (self.bytes > 1) as u64
    }
}
