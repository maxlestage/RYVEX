//! The reader of `.jar` archives: the ZIP format with stored and deflated
//! entries, and the `Main-Class` of the manifest.
//!
//! The entries are found through the central directory at the end of the
//! file. Deflate (RFC 1951) is decoded here: stored, fixed and dynamic
//! blocks. The CRC-32 of each entry read is checked. Archives split in
//! several files, ZIP64 archives and encrypted entries give an error.

use crate::Error;

/// The classes of an archive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Jar {
    /// Each `.class` entry: its path in the archive and its bytes, in the
    /// order of the archive. `module-info.class` and the entries under
    /// `META-INF/` (the versions of multi-release archives) are left out.
    pub classes: Vec<(String, Vec<u8>)>,
    /// The `Main-Class` of `META-INF/MANIFEST.MF`, in the internal form
    /// (`pkg/Main`).
    pub main_class: Option<String>,
}

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(format!("jar: {}", msg.into())))
}

fn u16_at(b: &[u8], at: usize) -> Result<usize, Error> {
    match b.get(at..at + 2) {
        Some(x) => Ok(u16::from_le_bytes([x[0], x[1]]) as usize),
        None => err("truncated archive"),
    }
}

fn u32_at(b: &[u8], at: usize) -> Result<usize, Error> {
    match b.get(at..at + 4) {
        Some(x) => Ok(u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize),
        None => err("truncated archive"),
    }
}

/// The CRC-32 of ZIP (polynomial 0xEDB88320, reflected).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Reads the bits of a deflate stream, least significant first.
struct Bits<'a> {
    bytes: &'a [u8],
    pos: usize,
    bit: u32,
}

impl Bits<'_> {
    fn bit(&mut self) -> Result<u32, Error> {
        let Some(&b) = self.bytes.get(self.pos) else {
            return err("the deflate stream ends too early");
        };
        let r = (b >> self.bit) as u32 & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        Ok(r)
    }

    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        let mut r = 0;
        for i in 0..n {
            r |= self.bit()? << i;
        }
        Ok(r)
    }
}

/// A canonical Huffman code: how many codes each length has, and the
/// symbols in the order of their codes.
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, Error> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // More codes of a length than the shorter ones leave room for.
        let mut left = 1i32;
        for &c in &counts[1..] {
            left = left * 2 - c as i32;
            if left < 0 {
                return err("a Huffman code is over-subscribed");
            }
        }
        let mut offsets = [0u16; 16];
        for l in 1..15 {
            offsets[l + 1] = offsets[l] + counts[l];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, bits: &mut Bits) -> Result<u16, Error> {
        // `first` is the first code of the current length, `index` the
        // place of its symbol.
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= bits.bit()? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        err("a code of the deflate stream is not in its Huffman table")
    }
}

const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
/// The order in which the lengths of the code length code are written.
const CODE_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// Decompresses a deflate stream; `limit` bounds the size of the result.
pub fn inflate(bytes: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let mut bits = Bits { bytes, pos: 0, bit: 0 };
    let mut out: Vec<u8> = vec![];
    loop {
        let last = bits.bit()? == 1;
        match bits.bits(2)? {
            0 => {
                if bits.bit != 0 {
                    bits.bit = 0;
                    bits.pos += 1;
                }
                let len = u16_at(bytes, bits.pos)?;
                let nlen = u16_at(bytes, bits.pos + 2)?;
                if len != !nlen & 0xffff {
                    return err("a stored block has a bad length");
                }
                let Some(data) = bytes.get(bits.pos + 4..bits.pos + 4 + len) else {
                    return err("a stored block runs past the end");
                };
                if out.len() + len > limit {
                    return err("an entry is larger than its header says");
                }
                out.extend_from_slice(data);
                bits.pos += 4 + len;
            }
            kind @ (1 | 2) => {
                let (lit, dist) = if kind == 1 {
                    let mut lengths = [8u8; 288];
                    lengths[144..256].fill(9);
                    lengths[256..280].fill(7);
                    (Huffman::new(&lengths)?, Huffman::new(&[5u8; 30])?)
                } else {
                    dynamic_codes(&mut bits)?
                };
                loop {
                    let sym = lit.decode(&mut bits)? as usize;
                    if sym < 256 {
                        if out.len() >= limit {
                            return err("an entry is larger than its header says");
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let Some(&base) = LENGTH_BASE.get(sym - 257) else {
                            return err("a bad length symbol in the deflate stream");
                        };
                        let len = base as usize + bits.bits(LENGTH_EXTRA[sym - 257] as u32)? as usize;
                        let d = dist.decode(&mut bits)? as usize;
                        let Some(&base) = DIST_BASE.get(d) else {
                            return err("a bad distance symbol in the deflate stream");
                        };
                        let back = base as usize + bits.bits(DIST_EXTRA[d] as u32)? as usize;
                        if back > out.len() {
                            return err("a distance of the deflate stream reaches before the start");
                        }
                        if out.len() + len > limit {
                            return err("an entry is larger than its header says");
                        }
                        for _ in 0..len {
                            out.push(out[out.len() - back]);
                        }
                    }
                }
            }
            _ => return err("a deflate block of an unknown kind"),
        }
        if last {
            return Ok(out);
        }
    }
}

/// Reads the two Huffman codes of a dynamic block.
fn dynamic_codes(bits: &mut Bits) -> Result<(Huffman, Huffman), Error> {
    let nlit = bits.bits(5)? as usize + 257;
    let ndist = bits.bits(5)? as usize + 1;
    let ncode = bits.bits(4)? as usize + 4;
    if nlit > 286 || ndist > 30 {
        return err("a dynamic block declares too many codes");
    }
    let mut code_lengths = [0u8; 19];
    for &at in &CODE_ORDER[..ncode] {
        code_lengths[at] = bits.bits(3)? as u8;
    }
    let code = Huffman::new(&code_lengths)?;
    let mut lengths = vec![0u8; nlit + ndist];
    let mut i = 0;
    while i < lengths.len() {
        let sym = code.decode(bits)?;
        let (value, repeat) = match sym {
            0..=15 => (sym as u8, 1),
            16 => {
                if i == 0 {
                    return err("a repeat with no length before it");
                }
                (lengths[i - 1], 3 + bits.bits(2)? as usize)
            }
            17 => (0, 3 + bits.bits(3)? as usize),
            _ => (0, 11 + bits.bits(7)? as usize),
        };
        if i + repeat > lengths.len() {
            return err("the code lengths of a dynamic block run past their count");
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return err("a dynamic block has no end code");
    }
    Ok((Huffman::new(&lengths[..nlit])?, Huffman::new(&lengths[nlit..])?))
}

/// An entry of the central directory.
pub(crate) struct Entry {
    pub name: String,
    method: usize,
    crc: u32,
    compressed: usize,
    size: usize,
    header: usize,
}

pub(crate) fn entries(bytes: &[u8]) -> Result<Vec<Entry>, Error> {
    // The end record is at the end, before a comment of at most 65535 bytes.
    let Some(end) = (0..=bytes.len().saturating_sub(22))
        .rev()
        .take(65536)
        .find(|&i| bytes.len() >= 22 && bytes[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
    else {
        return err("not a ZIP archive (no end of central directory)");
    };
    let count = u16_at(bytes, end + 10)?;
    let mut at = u32_at(bytes, end + 16)?;
    if u16_at(bytes, end + 4)? != 0 || u16_at(bytes, end + 6)? != 0 {
        return err("archives split in several files are not supported");
    }
    if count == 0xffff || at == 0xffff_ffff {
        return err("ZIP64 archives are not supported");
    }
    let mut out = vec![];
    for _ in 0..count {
        if u32_at(bytes, at)? != 0x0201_4b50 {
            return err("a bad entry in the central directory");
        }
        let flags = u16_at(bytes, at + 8)?;
        let (name_len, extra_len, comment_len) =
            (u16_at(bytes, at + 28)?, u16_at(bytes, at + 30)?, u16_at(bytes, at + 32)?);
        let Some(name) = bytes.get(at + 46..at + 46 + name_len) else {
            return err("truncated archive");
        };
        let name = String::from_utf8_lossy(name).into_owned();
        if flags & 1 != 0 {
            return err(format!("the entry {name} is encrypted"));
        }
        let e = Entry {
            name,
            method: u16_at(bytes, at + 10)?,
            crc: u32_at(bytes, at + 16)? as u32,
            compressed: u32_at(bytes, at + 20)?,
            size: u32_at(bytes, at + 24)?,
            header: u32_at(bytes, at + 42)?,
        };
        if e.compressed == 0xffff_ffff || e.size == 0xffff_ffff || e.header == 0xffff_ffff {
            return err("ZIP64 archives are not supported");
        }
        out.push(e);
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

pub(crate) fn contents(bytes: &[u8], e: &Entry) -> Result<Vec<u8>, Error> {
    if u32_at(bytes, e.header)? != 0x0403_4b50 {
        return err(format!("the entry {} has a bad local header", e.name));
    }
    let start = e.header + 30 + u16_at(bytes, e.header + 26)? + u16_at(bytes, e.header + 28)?;
    let Some(data) = bytes.get(start..start + e.compressed) else {
        return err(format!("the entry {} runs past the end of the archive", e.name));
    };
    let out = match e.method {
        0 => data.to_vec(),
        8 => inflate(data, e.size)?,
        m => return err(format!("the entry {} uses the compression method {m}, which is not supported", e.name)),
    };
    if out.len() != e.size || crc32(&out) != e.crc {
        return err(format!("the entry {} is damaged (size or CRC-32)", e.name));
    }
    Ok(out)
}

/// The `Main-Class` of a manifest: lines of `Name: value`, a line starting
/// with a space continuing the one before.
fn main_class(manifest: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(manifest).replace("\r\n", "\n").replace('\r', "\n").replace("\n ", "");
    let value = text.lines().find_map(|l| l.strip_prefix("Main-Class:"))?;
    Some(value.trim().replace('.', "/"))
}

/// Reads the classes of a `.jar`.
pub fn read_jar(bytes: &[u8]) -> Result<Jar, Error> {
    let mut jar = Jar::default();
    for e in entries(bytes)? {
        if e.name == "META-INF/MANIFEST.MF" {
            jar.main_class = main_class(&contents(bytes, &e)?);
        } else if e.name.ends_with(".class")
            && !e.name.starts_with("META-INF/")
            && !e.name.ends_with("module-info.class")
        {
            let data = contents(bytes, &e)?;
            jar.classes.push((e.name, data));
        }
    }
    Ok(jar)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// A ZIP archive of stored entries.
    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = vec![];
        let mut directory = vec![];
        for (name, data) in entries {
            let header = out.len() as u32;
            let sizes = [crc32(data), data.len() as u32, data.len() as u32];
            out.extend([0x50, 0x4b, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            sizes.iter().for_each(|x| out.extend(x.to_le_bytes()));
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0, 0]);
            out.extend(name.as_bytes());
            out.extend(*data);
            directory.extend([0x50, 0x4b, 1, 2, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            sizes.iter().for_each(|x| directory.extend(x.to_le_bytes()));
            directory.extend((name.len() as u16).to_le_bytes());
            directory.extend([0; 12]);
            directory.extend(header.to_le_bytes());
            directory.extend(name.as_bytes());
        }
        let start = out.len() as u32;
        out.extend(&directory);
        out.extend([0x50, 0x4b, 5, 6, 0, 0, 0, 0]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((directory.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    #[test]
    fn checksum() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn inflate_blocks() {
        // A stored block: last, kind 0, the length and its complement.
        assert_eq!(inflate(&[1, 3, 0, 0xfc, 0xff, b'a', b'b', b'c'], 3).unwrap(), b"abc");
        // A block with the fixed codes, with matches.
        assert_eq!(inflate(&hex("4b4c4a4e84211d0508ad0700"), 100).unwrap(), b"abcabcabcabc, abcabc.");
        // A block with its own codes: 2384 bytes of text in 610.
        let packed = "5d9541921c210c04bfd24f40480888798d23ec838ff686ff6f4af6a193e3f4b2a2529454edf9faf5e7dbef1fdf9f9f5f4ffb\
                      3cf6fe6d9fa7bf7fc7e7f1f7effd7902e7f3f38cf7873e3e4fbe3ff8393151f2d458ef0f792ed9ef0feba8b0866b9a845269\
                      d72988b53895cca9efdc6694bc8f22a368a9b624874e41785faa05e9de75e326af7a08f521f51dea23748aad5ea75687fad1\
                      cf8d1deac73cba3ad4a7d477a8cf3a05f5b36a41fdac1bd97ae972a8df52ef50bfc5e8ec7d532b9ccd6fea98b3fba6c6fae0\
                      538ac093dff44c0e0473bda6afebcd752f206cc81b4107a53082164a392dc83165c720c79267e372918c1db4511347d047a6\
                      11091aa937d50347f7a67bc1d1a31d7da3d197e218e0e859e7c0d1a7ea0da78175ef0047df35c2e0f0e2181c6313ef9897fb\
                      558f13e1eadfe04884fa9c8d63228e04874fbd5b82c397de37c1e15b3ec8e08cc92f098e285f2538c2e5bfe4460af934c111\
                      293f273862caf793b35de331c1319aa668826398866d72bc5d333939dfa1d19de01835e133b907ea1c38c6ae7a5caeadeedd\
                      5c18d2b71a97b0381638728877756e16f565812397fab7c0319bfabc065790381638a6ebdd1657d5d0fb2eeeaa291f2c70cc\
                      2dbfecc6ec10c706c7eaf2dfee5c74153be058293f6f70ac25dfefc18d288e0d8e2345e7c0b143f3b61757a7e6728363af56\
                      8977475e855eb36bcdfe3b7b2ddf50556bd7fa4ddd7ffe782d6529b5c6156cc574fe855fbbd759aee1b373ab2e17b1659606\
                      ae625b95e6579cf7ff817e25ba57a65fa1de47c5fa95eb7d56b25fd1de77853bd3ddfc5fbe33e0cda322deee88a99467cc9b\
                      ef0a7a26bd85693efe02";
        let text: String = (0..120).map(|i| format!("{i} squared is {}; ", i * i)).collect();
        let packed = hex(packed);
        assert_eq!(inflate(&packed, text.len()).unwrap(), text.as_bytes());
        // The same stream, cut anywhere or given too little room, is an error.
        for cut in 0..packed.len() {
            assert!(inflate(&packed[..cut], text.len()).is_err(), "cut at {cut}");
        }
        assert!(inflate(&packed, text.len() - 1).is_err());
    }

    #[test]
    fn inflate_errors() {
        let message = |bytes: &[u8]| inflate(bytes, 100).unwrap_err().to_string();
        assert_eq!(message(&[7]), "jar: a deflate block of an unknown kind");
        assert_eq!(message(&[1, 3, 0, 0xfd, 0xff, 1, 2, 3]), "jar: a stored block has a bad length");
        assert_eq!(message(&[1, 3, 0, 0xfc, 0xff, 1]), "jar: a stored block runs past the end");
        assert_eq!(message(&[]), "jar: the deflate stream ends too early");
        // The fixed codes: the letter `a`, then a match that starts two bytes back.
        assert_eq!(message(&hex("4b044200")), "jar: a distance of the deflate stream reaches before the start");
    }

    #[test]
    fn archives() {
        let manifest = b"Manifest-Version: 1.0\r\nMain-Class: org.example.deeply.nested.packages.of.a.long.name.th\r\n at.wraps.Main\r\n\r\n";
        let bytes = zip(&[
            ("META-INF/MANIFEST.MF", manifest),
            ("org/example/A.class", b"first"),
            ("notes.txt", b"not a class"),
            ("module-info.class", b"skipped"),
            ("META-INF/versions/9/org/example/A.class", b"skipped"),
            ("B.class", b""),
        ]);
        let jar = read_jar(&bytes).unwrap();
        assert_eq!(
            jar.main_class.as_deref(),
            Some("org/example/deeply/nested/packages/of/a/long/name/that/wraps/Main")
        );
        assert_eq!(
            jar.classes,
            [("org/example/A.class".to_string(), b"first".to_vec()), ("B.class".to_string(), vec![])]
        );
        assert_eq!(read_jar(&zip(&[])).unwrap(), Jar::default());
        assert_eq!(read_jar(&zip(&[("A.class", b"x")])).unwrap().main_class, None);
    }

    #[test]
    fn damaged_archives() {
        let good = zip(&[("META-INF/MANIFEST.MF", b"Main-Class: A\n"), ("A.class", b"some bytes of a class")]);
        let message = |bytes: &[u8]| read_jar(bytes).unwrap_err().to_string();
        assert_eq!(message(b""), "jar: not a ZIP archive (no end of central directory)");
        assert_eq!(message(b"PK\x03\x04 and nothing else that would make an archive"), message(b""));
        // A changed byte of the data.
        let mut bytes = good.clone();
        let at = bytes.windows(4).position(|w| w == b"some").unwrap();
        bytes[at] ^= 1;
        assert_eq!(message(&bytes), "jar: the entry A.class is damaged (size or CRC-32)");
        // The flag of an encrypted entry, in the central directory.
        let mut bytes = good.clone();
        let directory = bytes.windows(4).position(|w| w == [0x50, 0x4b, 1, 2]).unwrap();
        bytes[directory + 8] |= 1;
        assert_eq!(message(&bytes), "jar: the entry META-INF/MANIFEST.MF is encrypted");
        // A compression method other than stored and deflated.
        let mut bytes = good.clone();
        bytes[directory + 10] = 12;
        assert_eq!(
            message(&bytes),
            "jar: the entry META-INF/MANIFEST.MF uses the compression method 12, which is not supported"
        );
        // Cut anywhere, or with any one byte changed: an error or an
        // archive, never a panic.
        for cut in 0..good.len() {
            let _ = read_jar(&good[..cut]);
        }
        for at in 0..good.len() {
            for change in [1, 0x80, 0xff] {
                let mut bytes = good.clone();
                bytes[at] ^= change;
                let _ = read_jar(&bytes);
            }
        }
    }
}
