//! The reader of `lib/modules`, the runtime image of a JDK (the jimage
//! format): where a JDK without `jmods` keeps its classes.
//!
//! The file is a header, an index and the resources, in the byte order
//! of the machine the JDK is for (the magic number says which):
//!
//! - the header: the magic number `0xCAFEDADA`, the version (major 1;
//!   minor 0, or 1 where the index also marks the preview versions of
//!   classes), flags, the number of resources, the length of the tables,
//!   and the sizes of the attributes and of the strings;
//! - the index: a table of redirections and a table of offsets, each of
//!   `length` 32-bit values, then the attributes of the locations, then
//!   the strings (modified UTF-8, each ended by a zero byte);
//! - the resources, at the offsets their locations give, counted from the
//!   end of the index.
//!
//! A resource is found by its path, `/java.base/java/lang/Object.class`,
//! through a perfect hash: the hash of the path picks a redirection, which
//! is either the slot of the location (`-1 - value`, when negative) or the
//! seed of a second hash that gives it (positive); the location found is
//! compared with the path, as a path the image lacks may land anywhere.
//! A location is a stream of attributes: a byte whose upper five bits are
//! the kind and lower three the length less one, then the value, most
//! significant byte first, until a kind of zero. Its module, parent
//! (package), base name and extension are offsets in the strings.
//!
//! The compression plugins of `jlink` leave a resource behind a header of
//! 29 bytes (`0xCAFEFAFA`, the compressed and uncompressed sizes, the name
//! of the plugin in the strings), perhaps more than once: `zip` (a zlib
//! stream, inflated by the reader of `jar`) and `compact-cp` (the strings
//! of the constant pool of a class moved to the strings of the image) are
//! undone here, and another plugin gives an error that names it. The JDKs
//! as distributed (Temurin, and the openjdk packages of Ubuntu, 21 and
//! 25) compress nothing; a runtime image made with `jlink --compress` does.
//!
//! The index is read when the image is opened, about a hundredth of the
//! file; a resource is read from the file when it is asked for.
//!
//! The format is that of `src/java.base/share/native/libjimage/imageFile.hpp`
//! and `imageDecompressor.cpp` in OpenJDK, and of the classes of
//! `jdk.internal.jimage` that read it in Java.

use crate::{Error, jar};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAGIC: u32 = 0xCAFE_DADA;
const HEADER: usize = 28;
/// The multiplier of the hash of paths, and its first seed.
const HASH_MULTIPLIER: u32 = 0x0100_0193;
const COMPRESSED_MAGIC: u32 = 0xCAFE_FAFA;
const COMPRESSED_HEADER: usize = 29;
/// The largest resource read: a class of the JDK is far smaller; a size
/// above it is that of a damaged image.
const LARGEST: u64 = 1 << 30;

/// The kinds of attributes of a location.
const MODULE: usize = 1;
const PARENT: usize = 2;
const BASE: usize = 3;
const EXTENSION: usize = 4;
const OFFSET: usize = 5;
const COMPRESSED: usize = 6;
const UNCOMPRESSED: usize = 7;
/// The flags of the preview versions, in images of version 1.1.
const KINDS: usize = 9;

/// An image: its index, and where its resources are.
pub(crate) struct Image {
    /// The path of the file, for the messages.
    name: String,
    /// The header and the index.
    index: Vec<u8>,
    big_endian: bool,
    length: usize,
    locations: usize,
    locations_size: usize,
    strings: usize,
    strings_size: usize,
    resources: Resources,
}

/// The bytes after the index: in the file, or in memory for the tests.
enum Resources {
    File {
        file: File,
        size: u64,
    },
    #[cfg(test)]
    Bytes(Vec<u8>),
}

/// The attributes of a location.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Location {
    module: u64,
    parent: u64,
    base: u64,
    extension: u64,
    offset: u64,
    compressed: u64,
    uncompressed: u64,
}

/// The hash of a path, from a seed: that of the image format, over the
/// bytes of the path.
fn hash(bytes: &[u8], seed: u32) -> u32 {
    bytes.iter().fold(seed, |h, &b| h.wrapping_mul(HASH_MULTIPLIER) ^ u32::from(b)) & 0x7FFF_FFFF
}

impl Image {
    /// Opens the image `path`: reads its header and its index.
    pub(crate) fn open(path: &Path) -> Result<Image, Error> {
        let name = path.display().to_string();
        let mut file = File::open(path).map_err(|e| Error::new(format!("cannot read {name}: {e}")))?;
        let size = file.metadata().map_err(|e| Error::new(format!("cannot read {name}: {e}")))?.len();
        let mut header = [0; HEADER];
        if size < HEADER as u64 {
            return Err(not_an_image(&name, "too short for its header"));
        }
        file.read_exact(&mut header).map_err(|e| Error::new(format!("cannot read {name}: {e}")))?;
        let index_size = index_size(&name, &header)?;
        if index_size > size {
            return Err(not_an_image(&name, "its index runs past the end of the file"));
        }
        let mut index = header.to_vec();
        index.resize(index_size as usize, 0);
        file.read_exact(&mut index[HEADER..]).map_err(|e| Error::new(format!("cannot read {name}: {e}")))?;
        Image::new(name, index, Resources::File { file, size: size - index_size })
    }

    /// The image whose bytes are `bytes`.
    #[cfg(test)]
    pub(crate) fn from_bytes(name: &str, mut bytes: Vec<u8>) -> Result<Image, Error> {
        if bytes.len() < HEADER {
            return Err(not_an_image(name, "too short for its header"));
        }
        let index_size = index_size(name, &bytes[..HEADER])?;
        if index_size > bytes.len() as u64 {
            return Err(not_an_image(name, "its index runs past the end of the file"));
        }
        let resources = bytes.split_off(index_size as usize);
        Image::new(name.to_string(), bytes, Resources::Bytes(resources))
    }

    fn new(name: String, index: Vec<u8>, resources: Resources) -> Result<Image, Error> {
        let big_endian = index[..4] == MAGIC.to_be_bytes();
        let field = |i: usize| u32_of(&index[4 * i..4 * i + 4], big_endian) as usize;
        let (length, locations_size, strings_size) = (field(4), field(5), field(6));
        let locations = HEADER + 8 * length;
        let strings = locations + locations_size;
        Ok(Image { name, index, big_endian, length, locations, locations_size, strings, strings_size, resources })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The number of slots of the tables, those of locations among them.
    pub(crate) fn len(&self) -> usize {
        self.length
    }

    fn u32_at(&self, at: usize) -> u32 {
        u32_of(&self.index[at..at + 4], self.big_endian)
    }

    fn damaged(&self, what: impl std::fmt::Display) -> Error {
        Error::new(format!("{} is damaged: {what}", self.name))
    }

    /// The string at `offset` in the strings of the image.
    pub(crate) fn string(&self, offset: u64) -> Result<&[u8], Error> {
        let strings = &self.index[self.strings..self.strings + self.strings_size];
        let rest = usize::try_from(offset).ok().and_then(|o| strings.get(o..));
        let Some(end) = rest.and_then(|rest| rest.iter().position(|&b| b == 0)) else {
            return Err(self.damaged(format!("no string at {offset}")));
        };
        Ok(&rest.unwrap_or_default()[..end])
    }

    /// The location in the slot `slot`, if there is one.
    pub(crate) fn location(&self, slot: usize) -> Result<Option<Location>, Error> {
        if slot >= self.length {
            return Ok(None);
        }
        let offset = self.u32_at(HEADER + 4 * (self.length + slot)) as usize;
        if offset == 0 {
            return Ok(None);
        }
        let attributes = &self.index[self.locations..self.locations + self.locations_size];
        let mut values = [0u64; KINDS];
        let mut at = offset;
        loop {
            let Some(&byte) = attributes.get(at) else {
                return Err(self.damaged(format!("the attributes at {offset} run past their end")));
            };
            let kind = usize::from(byte >> 3);
            if kind == 0 {
                break;
            }
            let n = usize::from(byte & 7) + 1;
            let Some(value) = attributes.get(at + 1..at + 1 + n) else {
                return Err(self.damaged(format!("the attributes at {offset} run past their end")));
            };
            let Some(slot) = values.get_mut(kind) else {
                return Err(self.damaged(format!("an attribute of the unknown kind {kind} at {offset}")));
            };
            *slot = value.iter().fold(0, |v, &b| v << 8 | u64::from(b));
            at += 1 + n;
        }
        Ok(Some(Location {
            module: values[MODULE],
            parent: values[PARENT],
            base: values[BASE],
            extension: values[EXTENSION],
            offset: values[OFFSET],
            compressed: values[COMPRESSED],
            uncompressed: values[UNCOMPRESSED],
        }))
    }

    /// The path of a location: `/module/parent/base.extension`, without
    /// the parts that are empty.
    pub(crate) fn path(&self, location: &Location) -> Result<String, Error> {
        let mut path = vec![];
        let module = self.string(location.module)?;
        if !module.is_empty() {
            path.push(b'/');
            path.extend(module);
            path.push(b'/');
        }
        let parent = self.string(location.parent)?;
        if !parent.is_empty() {
            path.extend(parent);
            path.push(b'/');
        }
        path.extend(self.string(location.base)?);
        let extension = self.string(location.extension)?;
        if !extension.is_empty() {
            path.push(b'.');
            path.extend(extension);
        }
        Ok(String::from_utf8_lossy(&path).into_owned())
    }

    /// The slot of the resource `path` (`/java.base/java/lang/Object.class`),
    /// if the image has it.
    pub(crate) fn find(&self, path: &str) -> Result<Option<usize>, Error> {
        if self.length == 0 {
            return Ok(None);
        }
        let first = hash(path.as_bytes(), HASH_MULTIPLIER) as usize % self.length;
        let redirect = self.u32_at(HEADER + 4 * first) as i32;
        let slot = match redirect {
            0 => return Ok(None),
            seed if seed > 0 => hash(path.as_bytes(), seed as u32) as usize % self.length,
            minus => (-1 - i64::from(minus)) as usize,
        };
        let Some(location) = self.location(slot)? else { return Ok(None) };
        Ok((self.path(&location)? == path).then_some(slot))
    }

    /// The bytes of the resource of a location, uncompressed.
    pub(crate) fn resource(&self, location: &Location) -> Result<Vec<u8>, Error> {
        let stored = if location.compressed != 0 { location.compressed } else { location.uncompressed };
        if stored > LARGEST || location.uncompressed > LARGEST {
            return Err(self.damaged(format!("a resource of {} bytes", stored.max(location.uncompressed))));
        }
        let mut bytes = self.read(location.offset, stored as usize)?;
        if location.compressed != 0 {
            bytes = self.decompress(bytes)?;
        }
        if bytes.len() as u64 != location.uncompressed {
            return Err(self.damaged(format!(
                "{} has {} bytes, not the {} of its location",
                self.path(location)?,
                bytes.len(),
                location.uncompressed
            )));
        }
        Ok(bytes)
    }

    /// `len` bytes of the resources, from `offset`.
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        let past = || self.damaged(format!("a resource at {offset} runs past the end of the file"));
        match &self.resources {
            #[cfg(test)]
            Resources::Bytes(bytes) => {
                let start = usize::try_from(offset).map_err(|_| past())?;
                bytes.get(start..start + len).map(<[u8]>::to_vec).ok_or_else(past)
            }
            Resources::File { file, size } => {
                if offset.checked_add(len as u64).is_none_or(|end| end > *size) {
                    return Err(past());
                }
                let index = self.index.len() as u64;
                let mut bytes = vec![0; len];
                let mut file = file;
                file.seek(SeekFrom::Start(index + offset))
                    .and_then(|_| file.read_exact(&mut bytes))
                    .map_err(|e| Error::new(format!("cannot read {}: {e}", self.name)))?;
                Ok(bytes)
            }
        }
    }

    /// Undoes the compression plugins of a resource, the last first.
    fn decompress(&self, mut bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
        while bytes.len() >= COMPRESSED_HEADER && u32_of(&bytes[..4], self.big_endian) == COMPRESSED_MAGIC {
            let size = u64_of(&bytes[4..12], self.big_endian);
            let uncompressed = u64_of(&bytes[12..20], self.big_endian);
            let plugin = self.string(u64::from(u32_of(&bytes[20..24], self.big_endian)))?;
            let Some(data) = usize::try_from(size).ok().and_then(|size| bytes.get(COMPRESSED_HEADER..)?.get(..size))
            else {
                return Err(self.damaged(format!("a compressed resource of {} bytes holds {size}", bytes.len())));
            };
            if uncompressed > LARGEST {
                return Err(self.damaged(format!("a resource of {uncompressed} bytes")));
            }
            let out = match plugin {
                b"zip" => zlib(data, uncompressed as usize),
                b"compact-cp" => self.compact_cp(data),
                _ => {
                    return Err(Error::new(format!(
                        "{}: a resource is compressed by the jlink plugin {}, which is not read \
                         (only zip and compact-cp are)",
                        self.name,
                        String::from_utf8_lossy(plugin)
                    )));
                }
            };
            bytes = out.map_err(|e| self.damaged(format!("{}: {e}", String::from_utf8_lossy(plugin))))?;
            if bytes.len() as u64 != uncompressed {
                return Err(self.damaged(format!(
                    "{} gives {} bytes, not {uncompressed}",
                    String::from_utf8_lossy(plugin),
                    bytes.len()
                )));
            }
        }
        Ok(bytes)
    }

    /// A class file whose constant pool has strings in the strings of the
    /// image (`compact-cp`, the plugin of `jlink` that shares strings):
    /// a string there is the tag 23 and its index; a descriptor is the
    /// tag 25, the index of the descriptor with its classes left out (an
    /// `L` and then `;`), and the indexes of the package and of the name
    /// of each of them. What follows the constant pool is as it was.
    fn compact_cp(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut r = Reader { data, at: 0 };
        let mut out = r.take(10)?.to_vec();
        let count = u16::from_be_bytes([out[8], out[9]]);
        let mut i = 1;
        while i < count {
            let tag = r.take(1)?[0];
            match tag {
                23 => {
                    let string = self.string(u64::from(r.index()?))?;
                    utf8(&mut out, string)?;
                }
                25 => {
                    let descriptor = self.string(u64::from(r.index()?))?;
                    let n = r.index()? as usize;
                    let mut indexes = Reader { data: r.take(n)?, at: 0 };
                    let mut text = vec![];
                    for &c in descriptor {
                        text.push(c);
                        if c == b'L' && n > 0 {
                            let package = self.string(u64::from(indexes.index()?))?;
                            if !package.is_empty() {
                                text.extend(package);
                                text.push(b'/');
                            }
                            text.extend(self.string(u64::from(indexes.index()?))?);
                        }
                    }
                    utf8(&mut out, &text)?;
                }
                1 => {
                    let len = r.take(2)?;
                    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                    out.push(1);
                    out.extend((len as u16).to_be_bytes());
                    out.extend(r.take(len)?);
                }
                _ => {
                    // The bytes that follow each other tag.
                    let size = match tag {
                        3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => 4,
                        5 | 6 => 8,
                        7 | 8 | 16 | 19 | 20 => 2,
                        15 => 3,
                        _ => return Err(Error::new(format!("a constant of the unknown tag {tag}"))),
                    };
                    if size == 8 {
                        // A long or a double takes two entries.
                        i += 1;
                    }
                    out.push(tag);
                    out.extend(r.take(size)?);
                }
            }
            i += 1;
        }
        out.extend(&data[r.at..]);
        Ok(out)
    }
}

/// The error of a file that is not an image.
fn not_an_image(name: &str, why: &str) -> Error {
    Error::new(format!("{name} is not a runtime image of a JDK: {why}"))
}

/// The size of the header and the index, from the header: an error if
/// the header is not that of an image this module reads.
fn index_size(name: &str, header: &[u8]) -> Result<u64, Error> {
    let big_endian = match header[..4] {
        [0xCA, 0xFE, 0xDA, 0xDA] => true,
        [0xDA, 0xDA, 0xFE, 0xCA] => false,
        _ => return Err(not_an_image(name, "it does not start with the magic number 0xCAFEDADA")),
    };
    let field = |i: usize| u64::from(u32_of(&header[4 * i..4 * i + 4], big_endian));
    let (major, minor) = (field(1) >> 16, field(1) & 0xFFFF);
    if major != 1 || minor > 1 {
        return Err(Error::new(format!(
            "{name} is a runtime image of the version {major}.{minor}, and only those of the versions 1.0 \
             and 1.1 are read"
        )));
    }
    let (length, locations, strings) = (field(4), field(5), field(6));
    Ok(HEADER as u64 + 8 * length + locations + strings)
}

fn u32_of(b: &[u8], big_endian: bool) -> u32 {
    let b = [b[0], b[1], b[2], b[3]];
    if big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
}

fn u64_of(b: &[u8], big_endian: bool) -> u64 {
    let b = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    if big_endian { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) }
}

/// A zlib stream (RFC 1950): two bytes, the deflate stream, and the
/// Adler-32 of what it holds.
fn zlib(data: &[u8], size: usize) -> Result<Vec<u8>, Error> {
    let [cmf, flg, ..] = *data else { return Err(Error::new("a zlib stream of less than two bytes")) };
    if cmf & 0x0F != 8 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 || flg & 0x20 != 0 {
        return Err(Error::new("not a zlib stream of deflate without a dictionary"));
    }
    let out = jar::inflate(&data[2..], size)?;
    let adler =
        data.len().checked_sub(4).map(|at| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]));
    if adler != Some(adler32(&out)) {
        return Err(Error::new("the Adler-32 of the zlib stream is not that of what it holds"));
    }
    Ok(out)
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in bytes.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

/// A constant of the tag 1, the string `bytes` (already in modified UTF-8).
fn utf8(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let Ok(len) = u16::try_from(bytes.len()) else {
        return Err(Error::new(format!("a string of {} bytes in a constant pool", bytes.len())));
    };
    out.push(1);
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

/// The bytes of a compressed resource, read in order.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let Some(bytes) = self.data.get(self.at..self.at + n) else {
            return Err(Error::new("a class file cut short"));
        };
        self.at += n;
        Ok(bytes)
    }

    /// An index of the strings: one to three bytes whose first has its
    /// upper bit set, the length in the next two and the upper bits of
    /// the value in the lower five; or else four bytes.
    fn index(&mut self) -> Result<u32, Error> {
        let first = self.take(1)?[0];
        if first & 0x80 == 0 {
            let rest = self.take(3)?;
            return Ok(u32::from_be_bytes([first, rest[0], rest[1], rest[2]]));
        }
        let n = usize::from(first >> 5 & 3);
        if n == 0 {
            return Err(Error::new("a compressed index of no bytes"));
        }
        let rest = self.take(n - 1)?;
        Ok(rest.iter().fold(u32::from(first & 0x1F), |v, &b| v << 8 | u32::from(b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of an image, and the offsets of the strings given to it
    /// besides those of its paths.
    struct Built {
        bytes: Vec<u8>,
        extra: Vec<u32>,
    }

    fn add_string(strings: &mut Vec<u8>, s: &[u8]) -> u32 {
        // Offset 0 is the empty string.
        if s.is_empty() {
            return 0;
        }
        let at = strings.len() as u32;
        strings.extend(s);
        strings.push(0);
        at
    }

    fn attribute(out: &mut Vec<u8>, kind: u8, value: u64) {
        if value == 0 {
            return;
        }
        let n = (8 - value.leading_zeros() as usize / 8).max(1);
        out.push(kind << 3 | (n as u8 - 1));
        out.extend(&value.to_be_bytes()[8 - n..]);
    }

    /// An image of `resources` (path, bytes stored, and the size
    /// uncompressed of those compressed) with the strings `strings_extra`
    /// first, in a byte order.
    fn build(resources: &[(&str, &[u8], Option<u64>)], strings_extra: &[&[u8]], big_endian: bool) -> Built {
        let put = |out: &mut Vec<u8>, v: u32| {
            out.extend(if big_endian { v.to_be_bytes() } else { v.to_le_bytes() });
        };
        let mut strings = vec![0];
        let extra = strings_extra.iter().map(|s| add_string(&mut strings, s)).collect();
        let length = resources.len();
        // The slots of the locations, by the perfect hash: a first hash
        // to a redirection, then a seed that sends every path of the
        // redirection to a free slot.
        let mut buckets: Vec<Vec<usize>> = vec![vec![]; length];
        for (i, (path, _, _)) in resources.iter().enumerate() {
            buckets[hash(path.as_bytes(), HASH_MULTIPLIER) as usize % length].push(i);
        }
        let mut redirect = vec![0i32; length];
        let mut slot_of = vec![usize::MAX; length];
        let mut taken = vec![false; length];
        let mut order: Vec<usize> = (0..length).collect();
        order.sort_by_key(|&b| std::cmp::Reverse(buckets[b].len()));
        for b in order {
            match buckets[b].len() {
                0 => {}
                1 => {
                    let free = (0..length).find(|&s| !taken[s]).unwrap();
                    taken[free] = true;
                    slot_of[buckets[b][0]] = free;
                    redirect[b] = -1 - free as i32;
                }
                _ => {
                    let seed = (1..)
                        .find(|&seed| {
                            let slots: Vec<usize> = buckets[b]
                                .iter()
                                .map(|&i| hash(resources[i].0.as_bytes(), seed) as usize % length)
                                .collect();
                            slots.iter().all(|&s| !taken[s])
                                && (1..slots.len()).all(|j| !slots[..j].contains(&slots[j]))
                        })
                        .unwrap();
                    for &i in &buckets[b] {
                        let s = hash(resources[i].0.as_bytes(), seed) as usize % length;
                        taken[s] = true;
                        slot_of[i] = s;
                    }
                    redirect[b] = seed as i32;
                }
            }
        }
        let mut locations = vec![0];
        let mut offsets = vec![0u32; length];
        let mut data: Vec<u8> = vec![];
        for (i, (path, stored, uncompressed)) in resources.iter().enumerate() {
            let rest = path.strip_prefix('/').unwrap();
            let (module, rest) = rest.split_once('/').unwrap();
            let (parent, file) = rest.rsplit_once('/').unwrap_or(("", rest));
            let (base, extension) = file.rsplit_once('.').unwrap_or((file, ""));
            offsets[slot_of[i]] = locations.len() as u32;
            for (kind, s) in [(1, module), (2, parent), (3, base), (4, extension)] {
                let at = add_string(&mut strings, s.as_bytes());
                attribute(&mut locations, kind, u64::from(at));
            }
            attribute(&mut locations, 5, data.len() as u64);
            match uncompressed {
                Some(size) => {
                    attribute(&mut locations, 6, stored.len() as u64);
                    attribute(&mut locations, 7, *size);
                }
                None => attribute(&mut locations, 7, stored.len() as u64),
            }
            locations.push(0);
            data.extend(*stored);
        }
        let mut bytes = vec![];
        for v in [MAGIC, 1 << 16, 0, length as u32, length as u32, locations.len() as u32, strings.len() as u32] {
            put(&mut bytes, v);
        }
        redirect.iter().for_each(|&r| put(&mut bytes, r as u32));
        offsets.iter().for_each(|&o| put(&mut bytes, o));
        bytes.extend(locations);
        bytes.extend(strings);
        bytes.extend(data);
        Built { bytes, extra }
    }

    /// The header of a compressed resource.
    fn compressed(plugin: u32, data: &[u8], uncompressed: usize, big_endian: bool) -> Vec<u8> {
        let mut out = vec![];
        let (u32b, u64b) = if big_endian {
            (u32::to_be_bytes as fn(u32) -> [u8; 4], u64::to_be_bytes as fn(u64) -> [u8; 8])
        } else {
            (u32::to_le_bytes as fn(u32) -> [u8; 4], u64::to_le_bytes as fn(u64) -> [u8; 8])
        };
        out.extend(u32b(COMPRESSED_MAGIC));
        out.extend(u64b(data.len() as u64));
        out.extend(u64b(uncompressed as u64));
        out.extend(u32b(plugin));
        out.extend(u32b(0));
        out.push(1);
        out.extend(data);
        out
    }

    /// `bytes` as a zlib stream of stored deflate blocks.
    fn zlib_stored(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        let chunks: Vec<&[u8]> = bytes.chunks(65535).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            out.push(u8::from(i + 1 == chunks.len()));
            out.extend((chunk.len() as u16).to_le_bytes());
            out.extend((!(chunk.len() as u16)).to_le_bytes());
            out.extend(*chunk);
        }
        out.extend(adler32(bytes).to_be_bytes());
        out
    }

    #[test]
    fn hashes() {
        // The hash of the format, with its first seed and with another.
        assert_eq!(hash(b"", HASH_MULTIPLIER), HASH_MULTIPLIER);
        assert_eq!(hash(b"a", HASH_MULTIPLIER), (HASH_MULTIPLIER.wrapping_mul(HASH_MULTIPLIER) ^ 0x61) & 0x7FFF_FFFF);
        assert_eq!(
            hash(b"ab", 7),
            ((7u32.wrapping_mul(HASH_MULTIPLIER) ^ 0x61).wrapping_mul(HASH_MULTIPLIER) ^ 0x62) & 0x7FFF_FFFF
        );
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn headers() {
        for big_endian in [false, true] {
            let built = build(&[("/java.base/java/lang/Object.class", b"\xCA\xFE\xBA\xBE", None)], &[], big_endian);
            let image = Image::from_bytes("modules", built.bytes.clone()).unwrap();
            assert_eq!((image.big_endian, image.len()), (big_endian, 1));
            let mut bytes = built.bytes.clone();
            bytes[0] ^= 1;
            let e = Image::from_bytes("modules", bytes).err().unwrap().to_string();
            assert!(e.contains("not a runtime image") && e.contains("0xCAFEDADA"), "{e}");
            let mut bytes = built.bytes.clone();
            let version = if big_endian { 5 } else { 6 };
            bytes[version] = 2;
            let e = Image::from_bytes("modules", bytes).err().unwrap().to_string();
            assert!(e.contains("version 2.0"), "{e}");
            let e = Image::from_bytes("modules", built.bytes[..40].to_vec()).err().unwrap().to_string();
            assert!(e.contains("its index runs past"), "{e}");
            let e = Image::from_bytes("modules", vec![0xDA; 10]).err().unwrap().to_string();
            assert!(e.contains("too short"), "{e}");
        }
    }

    #[test]
    fn lookups() {
        let names: Vec<String> = (0..300).map(|i| format!("/java.base/java/util/C{i}.class")).collect();
        let contents: Vec<Vec<u8>> = (0..300).map(|i| format!("class {i}").into_bytes()).collect();
        let mut resources: Vec<(&str, &[u8], Option<u64>)> =
            names.iter().zip(&contents).map(|(n, c)| (n.as_str(), c.as_slice(), None)).collect();
        resources.push(("/java.base/module-info.class", b"module", None));
        resources.push(("/packages/java.lang/java.base", b"", None));
        for big_endian in [false, true] {
            let image = Image::from_bytes("modules", build(&resources, &[], big_endian).bytes).unwrap();
            for (path, stored, _) in &resources {
                let slot = image.find(path).unwrap().unwrap_or_else(|| panic!("{path}"));
                let location = image.location(slot).unwrap().unwrap();
                assert_eq!(image.path(&location).unwrap(), *path);
                assert_eq!(image.resource(&location).unwrap(), *stored);
            }
            for path in ["/java.base/java/util/C300.class", "/java.base/java/util/C1.clas", "/java.base/C1.class", ""] {
                assert_eq!(image.find(path).unwrap(), None, "{path}");
            }
        }
    }

    #[test]
    fn zip_resources() {
        let class: Vec<u8> = (0..70000u32).map(|i| (i % 251) as u8).collect();
        for big_endian in [false, true] {
            let zip = 1; // the offset of "zip" in the strings
            let stored = compressed(zip, &zlib_stored(&class), class.len(), big_endian);
            let mut bad = zlib_stored(&class);
            let last = bad.len() - 1;
            bad[last] ^= 1;
            let bad = compressed(zip, &bad, class.len(), big_endian);
            let unknown = compressed(5, b"?", 1, big_endian);
            let built = build(
                &[
                    ("/java.base/A.class", &stored, Some(class.len() as u64)),
                    ("/java.base/B.class", &bad, Some(class.len() as u64)),
                    ("/java.base/C.class", &unknown, Some(1)),
                ],
                &[b"zip", b"lz4"],
                big_endian,
            );
            assert_eq!(built.extra, [1, 5]);
            let image = Image::from_bytes("modules", built.bytes).unwrap();
            let get = |path| image.resource(&image.location(image.find(path).unwrap().unwrap()).unwrap().unwrap());
            assert_eq!(get("/java.base/A.class").unwrap(), class);
            let e = get("/java.base/B.class").unwrap_err().to_string();
            assert!(e.contains("damaged") && e.contains("Adler-32"), "{e}");
            let e = get("/java.base/C.class").unwrap_err().to_string();
            assert!(e.contains("plugin lz4") && e.contains("not read"), "{e}");
        }
    }

    /// A class whose constant pool has a string, a descriptor of four
    /// classes (one in the empty package), a long, a class and its name,
    /// its strings shared by `compact-cp` and then compressed by `zip`.
    #[test]
    fn shared_strings() {
        let descriptor = b"(Ljava/lang/String;ILjava/util/List;LTop;)LFoo/Bar;";
        let tail = [5, 0, 0, 0, 0, 0, 0, 0, 42, 7, 0, 6, 1, 0, 1, b'x', 0, 0x21, 0, 5, 0, 0];
        let mut class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 69, 0, 7, 1, 0, 5];
        class.extend(b"hello");
        class.push(1);
        class.extend((descriptor.len() as u16).to_be_bytes());
        class.extend(descriptor);
        class.extend(tail);

        let strings: [&[u8]; 11] = [
            b"compact-cp",
            b"zip",
            b"hello",
            b"(L;IL;L;)L;",
            b"java/lang",
            b"String",
            b"java/util",
            b"List",
            b"Top",
            b"Foo",
            b"Bar",
        ];
        let offsets = build(&[("/a/b.c", b"", None)], &strings, false).extra;
        // An index in one or two bytes, as the plugin writes them.
        let index = |v: u32| {
            assert!(v < 1 << 13);
            if v < 32 { vec![0x80 | 1 << 5 | v as u8] } else { vec![0x80 | 2 << 5 | (v >> 8) as u8, v as u8] }
        };
        let mut indexes = vec![];
        for i in [4, 5, 6, 7] {
            indexes.extend(index(offsets[i]));
        }
        // The empty package is the offset 0; an index may take four bytes.
        indexes.extend(index(0));
        indexes.extend(index(offsets[8]));
        indexes.extend(offsets[9].to_be_bytes());
        indexes.extend(index(offsets[10]));
        let mut shared = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 69, 0, 7, 23];
        shared.extend(index(offsets[2]));
        shared.push(25);
        shared.extend(index(offsets[3]));
        shared.extend(index(indexes.len() as u32));
        shared.extend(&indexes);
        shared.extend(tail);
        for big_endian in [false, true] {
            let inner = compressed(offsets[0], &shared, class.len(), big_endian);
            let outer = compressed(offsets[1], &zlib_stored(&inner), inner.len(), big_endian);
            let built = build(&[("/java.base/p/Q.class", &outer, Some(class.len() as u64))], &strings, big_endian);
            assert_eq!(built.extra, offsets);
            let image = Image::from_bytes("modules", built.bytes).unwrap();
            let location = image.location(image.find("/java.base/p/Q.class").unwrap().unwrap()).unwrap().unwrap();
            assert_eq!(image.resource(&location).unwrap(), class);
        }
    }

    #[test]
    fn short_and_long_indexes() {
        let data = [0xA5, 0xC1, 0x02, 0xE0, 0x01, 0x02, 0x00, 0x01, 0x02, 0x03, 0x80];
        let mut r = Reader { data: &data, at: 0 };
        assert_eq!(r.index().unwrap(), 5);
        assert_eq!(r.index().unwrap(), 0x102);
        assert_eq!(r.index().unwrap(), 0x0102);
        assert_eq!(r.index().unwrap(), 0x0001_0203);
        assert!(r.index().is_err());
    }
}
