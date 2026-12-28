//! The debugging information of a unit in any language: a tree of entries
//! ([`Entry`]), each a tag and its attributes, written with the lines, the
//! files and the code of an [`object::Unit`](crate::object::Unit), in the
//! same sections. The entries of a unit of C are always the same few, for
//! which `object` has abbreviations of its own; those of C++, of Rust or of
//! Swift, with their namespaces, their classes and their enumerations, are
//! what the front-end wrote: the abbreviations are made for them here.

use crate::dwarf::Format;
use crate::object::{self, Section, Start, Unit};
use std::collections::HashMap;

/// An entry, by its index in the list it is in.
pub type EntryId = usize;

/// The value of an attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attr {
    Unsigned(u64),
    Signed(i64),
    Text(String),
    /// It is there: true.
    Flag,
    /// Another entry of the list.
    Entry(EntryId),
    /// An expression of DWARF.
    Expr(Vec<u8>),
    /// The expression of the address of a symbol.
    Symbol(String),
    /// An address: a symbol plus an offset.
    Address(String, u64),
    /// A size of code, for `DW_AT_high_pc`.
    Size(u64),
    /// The expression of a place over each range of the code of the function
    /// of a symbol (`.debug_loclists`).
    Places(String, Vec<(u64, u64, Vec<u8>)>),
    /// Ranges of the code of the function of a symbol (`.debug_rnglists`).
    Ranges(String, Vec<(u64, u64)>),
}

impl Attr {
    fn form(&self) -> u64 {
        match self {
            Attr::Unsigned(_) => object::DW_FORM_UDATA,
            Attr::Signed(_) => DW_FORM_SDATA,
            Attr::Text(_) => object::DW_FORM_STRP,
            Attr::Flag => object::DW_FORM_FLAG_PRESENT,
            Attr::Entry(_) => object::DW_FORM_REF4,
            Attr::Expr(_) | Attr::Symbol(_) => object::DW_FORM_EXPRLOC,
            Attr::Address(..) => object::DW_FORM_ADDR,
            Attr::Size(_) => object::DW_FORM_DATA8,
            Attr::Places(..) | Attr::Ranges(..) => object::DW_FORM_SEC_OFFSET,
        }
    }
}

const DW_FORM_SDATA: u64 = 0x0d;

/// An entry of the debugging information.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// `DW_TAG_*`.
    pub tag: u64,
    /// `DW_AT_*`, and its value.
    pub attrs: Vec<(u64, Attr)>,
    /// The entries inside it, each inside one only.
    pub children: Vec<EntryId>,
}

impl Unit {
    /// The sections, as those of [`Unit::write`], of a unit in `language`
    /// (`DW_LANG_*`) whose entry has the entries given: those that are in no
    /// other. Of the unit itself, its files, its directory, its producer,
    /// its code and the lines of its functions are read, no more.
    pub fn write_tree(&self, format: Format, language: u16, entries: &[Entry]) -> Vec<Section> {
        // The abbreviations: those of the unit, then one for each shape of
        // entry met.
        let mut abbreviations = object::abbreviations();
        abbreviations.retain(|a| matches!(a.0, object::AB_UNIT | object::AB_UNIT_RANGES));
        let mut codes = HashMap::new();
        let code: Vec<u64> = entries
            .iter()
            .map(|e| {
                let forms: Vec<(u64, u64)> = e.attrs.iter().map(|(at, value)| (*at, value.form())).collect();
                let shape = (e.tag, !e.children.is_empty(), forms);
                let next = object::AB_UNIT_RANGES + 1 + codes.len() as u64;
                *codes.entry(shape.clone()).or_insert_with(|| {
                    abbreviations.push((next, shape.0, shape.1, shape.2));
                    next
                })
            })
            .collect();
        let Start { abbrev, line, mut info, mut strs, line_strs, mut rnglists } =
            self.start(format, language, abbreviations);
        let mut loclists = object::lists(format);
        let (mut places, mut ranges) = (false, self.code.len() > 1);

        let mut inside = vec![false; entries.len()];
        for &c in entries.iter().flat_map(|e| &e.children) {
            inside[c] = true;
        }
        let mut at = vec![0u32; entries.len()];
        let mut refs: Vec<(usize, EntryId)> = vec![];
        for top in (0..entries.len()).filter(|&i| !inside[i]) {
            // Each entry, then those inside it; none where they end.
            let mut stack = vec![Some(top)];
            while let Some(next) = stack.pop() {
                let Some(i) = next else {
                    info.u8(0);
                    continue;
                };
                at[i] = info.bytes.len() as u32;
                info.uleb(code[i]);
                for (_, value) in &entries[i].attrs {
                    match value {
                        Attr::Unsigned(x) => info.uleb(*x),
                        Attr::Signed(x) => info.sleb(*x),
                        Attr::Text(s) => {
                            // A string ends at its first zero.
                            let s = s.split('\0').next().unwrap_or("");
                            info.offset_in(".debug_str", strs.add(s));
                        }
                        Attr::Flag => {}
                        Attr::Entry(e) => {
                            refs.push((info.bytes.len(), *e));
                            info.u32(0);
                        }
                        Attr::Expr(e) => {
                            info.uleb(e.len() as u64);
                            info.bytes.extend_from_slice(e);
                        }
                        Attr::Symbol(s) => {
                            info.uleb(1 + format.address_size as u64);
                            info.u8(object::DW_OP_ADDR);
                            info.addr(s, 0);
                        }
                        Attr::Address(s, offset) => info.addr(s, *offset as i64),
                        Attr::Size(n) => info.u64(*n),
                        Attr::Places(symbol, list) => {
                            places = true;
                            info.offset_in(".debug_loclists", loclists.bytes.len() as u32);
                            for (from, to, expr) in list {
                                loclists.u8(object::DW_LLE_START_LENGTH);
                                loclists.addr(symbol, *from as i64);
                                loclists.uleb(to - from);
                                loclists.uleb(expr.len() as u64);
                                loclists.bytes.extend_from_slice(expr);
                            }
                            loclists.u8(object::DW_LLE_END_OF_LIST);
                        }
                        Attr::Ranges(symbol, list) => {
                            ranges = true;
                            info.offset_in(".debug_rnglists", rnglists.bytes.len() as u32);
                            for (from, to) in list {
                                rnglists.u8(object::DW_RLE_START_LENGTH);
                                rnglists.addr(symbol, *from as i64);
                                rnglists.uleb(to - from);
                            }
                            rnglists.u8(object::DW_RLE_END_OF_LIST);
                        }
                    }
                }
                if !entries[i].children.is_empty() {
                    stack.push(None);
                    stack.extend(entries[i].children.iter().rev().map(|&c| Some(c)));
                }
            }
        }
        info.u8(0);
        for (field, entry) in refs {
            info.patch(field, at[entry] as u64, 4);
        }
        info.patch_length(0);

        let mut sections = vec![
            Section { name: ".debug_abbrev", bytes: abbrev, relocs: vec![] },
            info.section(".debug_info"),
            line,
            Section { name: ".debug_str", bytes: strs.bytes, relocs: vec![] },
            Section { name: ".debug_line_str", bytes: line_strs.bytes, relocs: vec![] },
        ];
        if places {
            loclists.patch_length(0);
            sections.push(loclists.section(".debug_loclists"));
        }
        if ranges {
            rnglists.patch_length(0);
            sections.push(rnglists.section(".debug_rnglists"));
        }
        sections
    }
}
