//! What the inline assembly of a function writes in other sections than
//! that of the function (`.pushsection`), as the tables of Linux do: the
//! places that may fault, those that a processor with an instruction more
//! has patched, those of `BUG()`.
//!
//! The assembler makes a small object of such a statement, and the bytes of
//! its code go in the function as those of any other. The rest of the object
//! stays with the function, whichever way it goes to the object of the unit
//! (compiled on another machine, kept between builds): it is the `symbol` of
//! a relocation of the kind [`RelocKind::Apart`], at the place of the
//! statement. [`crate::elf::write_object`] joins them all, by the function
//! that the assembler gave ([`joined_by`]): it depends on this crate.

use crate::{CodeReloc, Error, Object, RelocKind, Result};
use std::sync::OnceLock;

/// What a statement writes apart: the function it is in, where its code is
/// from the start of that function, and its object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub function: String,
    pub offset: u32,
    /// How many bytes the `.text` of its object has before that code.
    pub before: u32,
    pub object: Vec<u8>,
}

/// Joins parts to the object of their unit.
pub type Join = fn(&[u8], &[Part]) -> std::result::Result<Vec<u8>, String>;

static JOIN: OnceLock<Join> = OnceLock::new();

/// Says who joins the parts.
pub fn joined_by(join: Join) {
    JOIN.get_or_init(|| join);
}

/// What a statement keeps of its object, among the relocations of its
/// function: a byte is the character of its number. `before` is that of
/// [`Part`].
pub fn reloc(object: &[u8], before: u32) -> CodeReloc {
    let symbol = object.iter().map(|&b| char::from(b)).collect();
    CodeReloc { offset: 0, kind: RelocKind::Apart, symbol, addend: before.into() }
}

/// Whether a statement of the object writes something apart.
pub fn is_in(object: &Object) -> bool {
    object.functions.iter().any(|f| f.relocs.iter().any(|r| r.kind == RelocKind::Apart))
}

/// The object without its parts, and them.
pub(crate) fn taken(object: &Object) -> (Object, Vec<Part>) {
    let mut object = object.clone();
    let mut parts = vec![];
    for f in &mut object.functions {
        f.relocs.retain(|r| {
            if r.kind == RelocKind::Apart {
                let bytes = r.symbol.chars().map(|c| c as u32 as u8).collect();
                parts.push(Part { function: f.name.clone(), offset: r.offset, before: r.addend as u32, object: bytes });
            }
            r.kind != RelocKind::Apart
        });
    }
    (object, parts)
}

pub(crate) fn join(object: &[u8], parts: &[Part]) -> Result<Vec<u8>> {
    let join = JOIN.get().ok_or_else(|| Error("no assembler to join the sections of inline assembly".into()))?;
    join(object, parts).map_err(Error)
}
