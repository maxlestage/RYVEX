//! Static libraries: archives of the `ar` format (`.a`, `.lib`), as the
//! tools of GNU, of LLVM (`llvm-ar`, `llvm-dlltool`, `llvm-lib`) and of
//! Microsoft write them.
//!
//! An archive starts with `!<arch>\n`; then come its members, each after a
//! header of 60 bytes (its name in 16, its size in decimal at 48, `` `\n``
//! at the end) and starting on an even offset. Some members are not files:
//!
//! - `/`, the table of symbols of GNU and of the first linker member of
//!   Microsoft: the number of symbols, then the offset of the member that
//!   defines each one (big-endian, 4 bytes each), then their names, ended by
//!   zeros. Microsoft's archives have a second `/` (little-endian, members
//!   by number), which the first one makes useless here; `/SYM64/` is the
//!   first one with offsets of 8 bytes;
//! - `//`, the long names: a member whose name is longer than 15 bytes is
//!   named `/` and the offset of its name there, which ends with `/\n` (GNU)
//!   or `\0` (LLVM for COFF, Microsoft);
//! - BSD names their long members `#1/` and the length of the name, which
//!   starts the data of the member; its table is `__.SYMDEF`, which is not
//!   read: the symbols of such an archive are those its members define,
//!   which the linker reads itself, as for an archive without a table.
//!
//! A short name ends with `/` (GNU, Microsoft) or with spaces (BSD).
//! Thin archives (`!<thin>\n`), whose members are other files, are refused.

use crate::{Error, Result};

/// A member of an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member<'a> {
    /// Its name, without the `/` that ends a short one.
    pub name: String,
    /// The offset of its header in the archive, which the table of symbols
    /// gives.
    pub offset: usize,
    pub data: &'a [u8],
}

/// An archive read: its members and its table of symbols, if it has one.
#[derive(Debug)]
pub struct Archive<'a> {
    pub members: Vec<Member<'a>>,
    /// The symbols the members define, with the offset of the header of the
    /// member that defines each one, in the order of the table.
    pub symbols: Option<Vec<(String, usize)>>,
}

impl<'a> Archive<'a> {
    /// The member whose header is at `offset`.
    pub fn member_at(&self, offset: usize) -> Option<usize> {
        self.members.iter().position(|m| m.offset == offset)
    }
}

/// The first bytes of an archive.
pub const MAGIC: &[u8] = b"!<arch>\n";

/// Whether these bytes are an archive.
pub fn is_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn decimal(field: &[u8], what: &str) -> Result<usize> {
    let text = std::str::from_utf8(field).map_err(|_| Error(format!("archive: the {what} is not text")))?;
    let text = text.trim_end_matches(' ');
    if text.is_empty() {
        return Ok(0);
    }
    text.parse().map_err(|_| Error(format!("archive: {text:?} is not the {what}")))
}

fn be(bytes: &[u8], at: usize, width: usize) -> Result<usize> {
    let field = bytes.get(at..at + width).ok_or_else(|| Error("archive: the table of symbols is cut".into()))?;
    Ok(field.iter().fold(0usize, |n, &b| n << 8 | b as usize))
}

/// The table of symbols of GNU: a count, offsets of `width` bytes, names.
fn symbol_table(data: &[u8], width: usize) -> Result<Vec<(String, usize)>> {
    let count = be(data, 0, width)?;
    if count > data.len() / width {
        return Err(Error("archive: the table of symbols is cut".into()));
    }
    let mut names = data[width * (count + 1)..].split(|&b| b == 0);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let offset = be(data, width * (i + 1), width)?;
        let name = names.next().ok_or_else(|| Error("archive: the table of symbols is cut".into()))?;
        out.push((String::from_utf8_lossy(name).into_owned(), offset));
    }
    Ok(out)
}

/// Reads an archive.
pub fn read(bytes: &[u8]) -> Result<Archive<'_>> {
    if bytes.starts_with(b"!<thin>\n") {
        return Err(Error("thin archives, whose members are other files, are not read".into()));
    }
    if !is_archive(bytes) {
        return Err(Error("not an archive".into()));
    }
    let mut at = MAGIC.len();
    let mut members = vec![];
    let mut symbols = None;
    let mut long_names: &[u8] = &[];
    while at < bytes.len() {
        // A byte of padding after a member of odd size; some writers put a
        // newline at the very end.
        if bytes.len() - at < 60 {
            if bytes[at..].iter().all(|&b| b == b'\n' || b == 0) {
                break;
            }
            return Err(Error(format!("archive: a header is cut at {at}")));
        }
        let header = &bytes[at..at + 60];
        if &header[58..60] != b"`\n" {
            return Err(Error(format!("archive: no header at {at}")));
        }
        let size = decimal(&header[48..58], "size of a member")?;
        let start = at + 60;
        let end = start.checked_add(size).filter(|&e| e <= bytes.len());
        let end = end.ok_or_else(|| Error(format!("archive: the member at {at} is cut")))?;
        let mut data = &bytes[start..end];
        let raw = String::from_utf8_lossy(&header[..16]).into_owned();
        let raw = raw.trim_end_matches(' ');
        let name = match raw {
            "/" | "/SYM64/" => {
                // The first one only: a second `/` is Microsoft's own table.
                if symbols.is_none() {
                    symbols = Some(symbol_table(data, if raw == "/" { 4 } else { 8 })?);
                }
                None
            }
            "//" => {
                long_names = data;
                None
            }
            "__.SYMDEF" | "__.SYMDEF SORTED" | "/<ECSYMBOLS>/" => None,
            _ if raw.starts_with("#1/") => {
                let n = decimal(&raw.as_bytes()[3..], "length of a name")?;
                if n > data.len() {
                    return Err(Error(format!("archive: the name of the member at {at} is cut")));
                }
                let name = String::from_utf8_lossy(&data[..n]).trim_end_matches('\0').to_string();
                data = &data[n..];
                Some(name)
            }
            _ if raw.starts_with('/') && raw[1..].bytes().all(|b| b.is_ascii_digit()) => {
                let offset = decimal(&raw.as_bytes()[1..], "offset of a long name")?;
                let rest =
                    long_names.get(offset..).ok_or_else(|| Error(format!("archive: no long name at {offset}")))?;
                let end = rest.iter().position(|&b| b == b'\n' || b == 0).unwrap_or(rest.len());
                let name = String::from_utf8_lossy(&rest[..end]);
                Some(name.strip_suffix('/').unwrap_or(&name).to_string())
            }
            _ => Some(raw.strip_suffix('/').unwrap_or(raw).to_string()),
        };
        if let Some(name) = name {
            members.push(Member { name, offset: at, data });
        }
        at = end + (end & 1);
    }
    Ok(Archive { members, symbols })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, size: usize) -> Vec<u8> {
        let mut h = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes();
        assert_eq!(h.len(), 60);
        h.truncate(60);
        h
    }

    fn member(out: &mut Vec<u8>, name: &str, data: &[u8]) -> usize {
        let at = out.len();
        out.extend(header(name, data.len()));
        out.extend_from_slice(data);
        if out.len() % 2 == 1 {
            out.push(b'\n');
        }
        at
    }

    #[test]
    fn members_long_names_and_the_table_are_read() {
        // The table needs the offsets of the members: built twice.
        let build = |offsets: [usize; 2]| {
            let mut table = vec![];
            table.extend(2u32.to_be_bytes());
            table.extend((offsets[0] as u32).to_be_bytes());
            table.extend((offsets[1] as u32).to_be_bytes());
            table.extend(b"first\0second_symbol\0");
            let mut out = MAGIC.to_vec();
            member(&mut out, "/", &table);
            member(&mut out, "//", b"a_member_with_a_long_name.o/\nanother_long_member_name.obj\0");
            let a = member(&mut out, "short.o/", b"abc");
            let b = member(&mut out, "/29", b"defg");
            member(&mut out, "/0", b"h");
            (out, [a, b])
        };
        let (_, offsets) = build([0, 0]);
        let (bytes, again) = build(offsets);
        assert_eq!(offsets, again);
        let a = read(&bytes).unwrap();
        let names: Vec<&str> = a.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["short.o", "another_long_member_name.obj", "a_member_with_a_long_name.o"]);
        assert_eq!(a.members[0].data, b"abc");
        assert_eq!(a.members[1].data, b"defg");
        assert_eq!(a.members[2].data, b"h");
        let symbols = a.symbols.as_ref().unwrap();
        assert_eq!(symbols, &[("first".to_string(), offsets[0]), ("second_symbol".to_string(), offsets[1])]);
        assert_eq!(a.member_at(offsets[1]), Some(1));
    }

    #[test]
    fn bsd_names_and_errors() {
        let mut out = MAGIC.to_vec();
        member(&mut out, "#1/20", b"a_name_of_20_bytes.oxyz");
        let a = read(&out).unwrap();
        assert_eq!((a.members[0].name.as_str(), a.members[0].data), ("a_name_of_20_bytes.o", &b"xyz"[..]));
        assert!(a.symbols.is_none());
        assert_eq!(read(b"!<thin>\n").unwrap_err().0, "thin archives, whose members are other files, are not read");
        assert_eq!(read(b"\x7fELF").unwrap_err().0, "not an archive");
        let mut cut = MAGIC.to_vec();
        cut.extend(header("x.o/", 100));
        cut.extend(b"short");
        assert!(read(&cut).unwrap_err().0.contains("is cut"));
    }
}
