//! The secure channel between a build and its workers ([`crate::dist`]):
//! what crosses the network is encrypted, and comes from someone who has
//! the key.
//!
//! Both sides have the same key, 32 random bytes in a file ([`Key`]). The
//! channel is the pattern NNpsk0 of the Noise Protocol Framework (revision
//! 34), `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, followed to the letter:
//!
//! - the build sends a fresh public key of X25519, the worker answers with
//!   one of its own; the key of the file goes into the hash both compute
//!   from the first message on, so that neither message has a right tag
//!   without it. Whoever has not the key learns nothing and is refused at
//!   the first message (the build) or at the second (the worker);
//! - the keys of the records come from that hash and from the secret the
//!   two fresh keys make: each connection has its own, one for each
//!   direction, and they are gone with it. Someone who recorded the
//!   connections and gets the file later cannot read them;
//! - a first message sent again by someone who recorded it gets an answer
//!   and nothing more: the request goes in the records, under keys only
//!   the build that made the message can compute.
//!
//! After that, each direction is a stream of records: a length on 2 bytes,
//! big-endian, and that many bytes, the tag of 16 bytes last. The nonce of
//! a record is its number, which is not sent: a record that is changed, cut,
//! left out, repeated, moved or sent back to its sender has a wrong tag,
//! which ends the stream. Nothing of a record is given out before its tag
//! is checked. The end of the stream says nothing by itself: the frames
//! inside have their length, and one cut short is an error.
//!
//! What the key does not do: it tells no machine from another. Whoever has
//! it may be a worker for the builds, or a build for the workers.

use crate::crypto::{self, TAG};
use std::io::{self, Read, Write};
use std::path::Path;

const NAME: &[u8] = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// The largest record: what 2 bytes can say.
const MAX_RECORD: usize = 65535;
/// The size of a message of the handshake: a public key and a tag.
pub const HANDSHAKE: usize = 32 + TAG;

/// The key a build and its workers share.
#[derive(Clone)]
pub struct Key([u8; 32]);

/// The word before the key in its file: what it is, and the version of the
/// form.
const FILE_WORD: &str = "ryvex-worker-key-1";

/// Never shown, by mistake neither.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    /// A new key, from the random numbers of the system.
    pub fn random() -> Result<Key, String> {
        crypto::random().map(Key)
    }

    #[cfg(test)]
    pub fn of(bytes: [u8; 32]) -> Key {
        Key(bytes)
    }

    /// The key of a file [`Key::write_new`] made. One that others than its
    /// owner can read or write is refused: it is no secret.
    pub fn read(path: &Path) -> Result<Key, String> {
        let shown = path.display();
        let wrong = |e: io::Error| format!("the key {shown}: {e}");
        let file = std::fs::File::open(path).map_err(wrong)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata().map_err(wrong)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "the key {shown}: others than its owner can read or write it (mode {mode:04o}): chmod 600, and \
                     a new key (ryvex worker --new-key) if someone may have read it"
                ));
            }
        }
        let mut text = String::new();
        let not_one = || format!("the key {shown}: not a key of ryvex worker --new-key");
        file.take(1024).read_to_string(&mut text).map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => not_one(),
            _ => wrong(e),
        })?;
        let hex = text.trim().strip_prefix(FILE_WORD).and_then(|rest| rest.strip_prefix(' ')).ok_or_else(not_one)?;
        let bytes: [u8; 32] =
            crypto::from_hex(hex).and_then(|b| b.try_into().ok()).filter(|b| *b != [0; 32]).ok_or_else(not_one)?;
        Ok(Key(bytes))
    }

    /// Writes the key to a new file that only its owner can read. A file
    /// that exists is left as it is: builds may still use its key.
    pub fn write_new(&self, path: &Path) -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let wrong = |e: io::Error| match e.kind() {
            io::ErrorKind::AlreadyExists => format!("{}: the file exists, and is left as it is", path.display()),
            _ => format!("{}: {e}", path.display()),
        };
        let mut file = options.open(path).map_err(wrong)?;
        let text = format!("{FILE_WORD} {}\n", ryvex_ir::sha256::to_hex(&self.0));
        file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).map_err(wrong)
    }
}

/// A key and the number of the next record under it (the CipherState of
/// Noise).
struct Cipher {
    key: [u8; 32],
    next: u64,
}

impl Cipher {
    fn new(key: [u8; 32]) -> Cipher {
        Cipher { key, next: 0 }
    }

    /// The nonce of the next record; the numbers never come back.
    fn nonce(&mut self) -> Result<[u8; 12], String> {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.next.to_le_bytes());
        self.next = self.next.checked_add(1).ok_or("too many records under a key")?;
        Ok(nonce)
    }

    /// Encrypts `data`, and puts the tag after it.
    fn seal(&mut self, ad: &[u8], data: &mut Vec<u8>) -> Result<(), String> {
        let nonce = self.nonce()?;
        let tag = crypto::seal(&self.key, &nonce, ad, data);
        data.extend_from_slice(&tag);
        Ok(())
    }

    /// Decrypts `data`, which ends with its tag; `false` when the tag is
    /// wrong.
    fn open(&mut self, ad: &[u8], data: &mut Vec<u8>) -> Result<bool, String> {
        let Some(at) = data.len().checked_sub(TAG) else { return Ok(false) };
        let nonce = self.nonce()?;
        let (text, tag) = data.split_at_mut(at);
        if !crypto::open(&self.key, &nonce, ad, text, tag) {
            return Ok(false);
        }
        data.truncate(at);
        Ok(true)
    }
}

/// What the two sides make of the messages of the handshake (the
/// SymmetricState and the HandshakeState of Noise, for NNpsk0).
pub struct Handshake {
    /// The chaining key, from which the keys of the records come.
    chain: [u8; 32],
    /// The hash of all that was said.
    hash: [u8; 32],
    cipher: Cipher,
    /// The secret of this side for this connection only.
    secret: [u8; 32],
}

impl Handshake {
    /// Both sides start from the key and from the same `prologue` (what
    /// they say the protocol is). `secret` is random, and serves once.
    fn start(key: &Key, prologue: &[u8], secret: [u8; 32]) -> Handshake {
        // A name of more than 32 bytes is hashed.
        let name = crypto::sha256(&[NAME]);
        let mut h = Handshake { chain: name, hash: name, cipher: Cipher::new([0; 32]), secret };
        h.mix_hash(prologue);
        // The word psk, before the first message.
        let mut out = [0u8; 96];
        crypto::hkdf_expand(&crypto::hkdf_extract(&h.chain, &key.0), &[], &mut out);
        let (chain, rest) = out.split_at(32);
        h.chain.copy_from_slice(chain);
        h.mix_hash(&rest[..32]);
        h.cipher = Cipher::new(rest[32..].try_into().expect("32 bytes"));
        h
    }

    /// A handshake with a fresh secret.
    pub fn new(key: &Key, prologue: &[u8]) -> Result<Handshake, String> {
        Ok(Handshake::start(key, prologue, crypto::random()?))
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = crypto::sha256(&[&self.hash, data]);
    }

    fn mix_key(&mut self, secret: &[u8]) {
        let mut out = [0u8; 64];
        crypto::hkdf_expand(&crypto::hkdf_extract(&self.chain, secret), &[], &mut out);
        self.chain.copy_from_slice(&out[..32]);
        self.cipher = Cipher::new(out[32..].try_into().expect("32 bytes"));
    }

    /// The word e: a public key, in the hash and (for a pattern with a
    /// shared key) in the keys.
    fn mix_public(&mut self, public: &[u8; 32]) {
        self.mix_hash(public);
        self.mix_key(public);
    }

    /// The word ee: the secret the two fresh keys make. A public key of
    /// small order, which makes the same one with every secret, is refused.
    fn mix_shared(&mut self, other: &[u8; 32]) -> Result<(), String> {
        let shared = crypto::x25519(&self.secret, other);
        if crypto::same(&shared, &[0; 32]) {
            return Err("a public key that is none".into());
        }
        self.mix_key(&shared);
        Ok(())
    }

    fn seal_payload(&mut self, payload: &[u8], message: &mut Vec<u8>) -> Result<(), String> {
        let mut sealed = payload.to_vec();
        self.cipher.seal(&self.hash, &mut sealed)?;
        self.mix_hash(&sealed);
        message.extend_from_slice(&sealed);
        Ok(())
    }

    fn open_payload(&mut self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let mut payload = sealed.to_vec();
        if !self.cipher.open(&self.hash, &mut payload)? {
            return Err("its key is not the one here".into());
        }
        self.mix_hash(sealed);
        Ok(payload)
    }

    /// The first message, of the build.
    pub fn write_first(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let public = crypto::x25519_public(&self.secret);
        self.mix_public(&public);
        let mut message = public.to_vec();
        self.seal_payload(payload, &mut message)?;
        Ok(message)
    }

    /// The worker reads the first message, and answers with the second: the
    /// payload it read and its answer.
    pub fn answer_first(&mut self, message: &[u8], payload: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (other, sealed) = message.split_first_chunk::<32>().ok_or("a message cut short")?;
        self.mix_public(other);
        let read = self.open_payload(sealed)?;
        let public = crypto::x25519_public(&self.secret);
        self.mix_public(&public);
        self.mix_shared(other)?;
        let mut answer = public.to_vec();
        self.seal_payload(payload, &mut answer)?;
        Ok((read, answer))
    }

    /// The build reads the second message: its payload.
    pub fn read_second(&mut self, message: &[u8]) -> Result<Vec<u8>, String> {
        let (other, sealed) = message.split_first_chunk::<32>().ok_or("a message cut short")?;
        self.mix_public(other);
        self.mix_shared(other)?;
        self.open_payload(sealed)
    }

    /// The keys of the records: from the build to the worker, and back.
    fn split(&self) -> (Cipher, Cipher) {
        let mut out = [0u8; 64];
        crypto::hkdf_expand(&crypto::hkdf_extract(&self.chain, &[]), &[], &mut out);
        let (first, second) = out.split_at(32);
        (Cipher::new(first.try_into().expect("32 bytes")), Cipher::new(second.try_into().expect("32 bytes")))
    }

    /// The channel of the build over `stream`.
    pub fn of_build<S>(self, stream: S) -> Channel<S> {
        let (send, receive) = self.split();
        Channel::new(stream, send, receive)
    }

    /// The channel of the worker over `stream`.
    pub fn of_worker<S>(self, stream: S) -> Channel<S> {
        let (receive, send) = self.split();
        Channel::new(stream, send, receive)
    }
}

/// A stream of records over another stream, once the handshake is done.
pub struct Channel<S> {
    stream: S,
    send: Cipher,
    receive: Cipher,
    /// What was written and not sent yet.
    out: Vec<u8>,
    /// The record that is read, and how much of it was given out.
    record: Vec<u8>,
    given: usize,
    /// Why nothing more is read or written.
    broken: Option<&'static str>,
}

impl<S> Channel<S> {
    fn new(stream: S, send: Cipher, receive: Cipher) -> Channel<S> {
        Channel { stream, send, receive, out: vec![], record: vec![], given: 0, broken: None }
    }

    fn check(&self) -> io::Result<()> {
        self.broken.map_or(Ok(()), |why| Err(io::Error::new(io::ErrorKind::InvalidData, why)))
    }

    fn breaks(&mut self, why: &'static str) -> io::Error {
        self.broken = Some(why);
        self.record.clear();
        self.given = 0;
        io::Error::new(io::ErrorKind::InvalidData, why)
    }
}

impl<S: Read> Channel<S> {
    /// Reads the next record: `false` when the stream ends before it.
    fn next_record(&mut self) -> io::Result<bool> {
        let mut length = [0u8; 2];
        loop {
            match self.stream.read(&mut length[..1]) {
                Ok(0) => return Ok(false),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if let Err(e) = self.stream.read_exact(&mut length[1..]) {
            self.breaks("a record cut short");
            return Err(e);
        }
        let length = u16::from_be_bytes(length) as usize;
        // An empty record says nothing: no one sends them here.
        if length <= TAG {
            return Err(self.breaks("a record of no length"));
        }
        self.record.resize(length, 0);
        self.given = 0;
        if let Err(e) = self.stream.read_exact(&mut self.record) {
            // What was read of it is not checked: never given out.
            self.breaks("a record cut short");
            return Err(e);
        }
        match self.receive.open(&[], &mut self.record) {
            Ok(true) => Ok(true),
            Ok(false) => Err(self.breaks("a record with a wrong tag: changed, or not from the one with the key")),
            Err(_) => Err(self.breaks("too many records")),
        }
    }
}

impl<S: Read> Read for Channel<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        if buf.is_empty() || (self.given == self.record.len() && !self.next_record()?) {
            return Ok(0);
        }
        let n = buf.len().min(self.record.len() - self.given);
        buf[..n].copy_from_slice(&self.record[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}

impl<S: Write> Channel<S> {
    fn send_record(&mut self) -> io::Result<()> {
        let mut record = std::mem::take(&mut self.out);
        if self.send.seal(&[], &mut record).is_err() {
            return Err(self.breaks("too many records"));
        }
        let sent =
            self.stream.write_all(&(record.len() as u16).to_be_bytes()).and_then(|()| self.stream.write_all(&record));
        if let Err(e) = sent {
            // Part of a record may be gone: nothing can follow it.
            self.breaks("a record that could not be sent whole");
            return Err(e);
        }
        record.clear();
        self.out = record;
        Ok(())
    }
}

impl<S: Write> Write for Channel<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        let room = MAX_RECORD - TAG - self.out.len();
        let n = buf.len().min(room);
        self.out.extend_from_slice(&buf[..n]);
        if n == room {
            self.send_record()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        if !self.out.is_empty() {
            self.send_record()?;
        }
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::vectors;

    /// The two sides of a handshake that went well, over nothing.
    fn pair() -> (Handshake, Handshake) {
        let key = Key::of([7; 32]);
        let mut build = Handshake::new(&key, b"test").unwrap();
        let mut worker = Handshake::new(&key, b"test").unwrap();
        let first = build.write_first(b"").unwrap();
        assert_eq!(first.len(), HANDSHAKE);
        let (read, second) = worker.answer_first(&first, b"").unwrap();
        assert!(read.is_empty() && second.len() == HANDSHAKE);
        assert!(build.read_second(&second).unwrap().is_empty());
        assert_eq!(build.hash, worker.hash);
        (build, worker)
    }

    /// The bytes a build sends for `data`, in records of their own for each
    /// part.
    fn records(build: Handshake, parts: &[&[u8]]) -> Vec<u8> {
        let mut c = build.of_build(vec![]);
        for p in parts {
            c.write_all(p).unwrap();
            c.flush().unwrap();
        }
        c.stream
    }

    fn read_all(worker: Handshake, bytes: &[u8]) -> (Vec<u8>, io::Result<usize>) {
        let mut out = vec![];
        let r = worker.of_worker(bytes).read_to_end(&mut out);
        (out, r)
    }

    /// The vector that the implementations of Noise share for this pattern.
    #[test]
    fn the_handshake_is_that_of_noise() {
        let cases = vectors::of("noise");
        assert_eq!(cases.len(), 1);
        let c = &cases[0];
        let key = Key::of(c.array("psk"));
        let prologue = c.bytes("prologue");
        let mut build = Handshake::start(&key, &prologue, c.array("initiator"));
        let mut worker = Handshake::start(&key, &prologue, c.array("responder"));
        let first = build.write_first(&c.bytes("plain0")).unwrap();
        assert_eq!(first, c.bytes("sealed0"));
        let (read, second) = worker.answer_first(&first, &c.bytes("plain1")).unwrap();
        assert_eq!(read, c.bytes("plain0"));
        assert_eq!(second, c.bytes("sealed1"));
        assert_eq!(build.read_second(&second).unwrap(), c.bytes("plain1"));
        assert_eq!(build.hash, c.array("hash"));
        assert_eq!(worker.hash, c.array("hash"));
        // The records: one of the build, one of the worker, and so on.
        let ((mut from_build, mut from_worker), (mut at_worker, mut at_build)) = (build.split(), worker.split());
        for i in 2..6 {
            let (send, receive) =
                if i % 2 == 0 { (&mut from_build, &mut at_worker) } else { (&mut from_worker, &mut at_build) };
            let mut data = c.bytes(&format!("plain{i}"));
            send.seal(&[], &mut data).unwrap();
            assert_eq!(data, c.bytes(&format!("sealed{i}")), "record {i}");
            assert!(receive.open(&[], &mut data).unwrap());
            assert_eq!(data, c.bytes(&format!("plain{i}")));
        }
    }

    #[test]
    fn another_key_or_a_changed_message_makes_no_channel() {
        let (key, other) = (Key::of([7; 32]), Key::of([8; 32]));
        // The keys differ: the worker refuses the first message.
        let first = Handshake::new(&key, b"p").unwrap().write_first(b"").unwrap();
        let e = Handshake::new(&other, b"p").unwrap().answer_first(&first, b"").unwrap_err();
        assert!(e.contains("key"), "{e}");
        // So does what they say the protocol is.
        assert!(Handshake::new(&key, b"q").unwrap().answer_first(&first, b"").is_err());
        // A bit changed anywhere, or a message cut short.
        for at in 0..first.len() {
            let mut bad = first.clone();
            bad[at] ^= 1 << (at % 8);
            assert!(Handshake::new(&key, b"p").unwrap().answer_first(&bad, b"").is_err(), "byte {at}");
            assert!(Handshake::new(&key, b"p").unwrap().answer_first(&first[..at], b"").is_err(), "cut at {at}");
        }
        // The same for the second message, and one from a worker without
        // the key, or the first sent back.
        for case in 0..HANDSHAKE + 3 {
            let mut build = Handshake::new(&key, b"p").unwrap();
            let first = build.write_first(b"").unwrap();
            let (_, mut second) = Handshake::new(&key, b"p").unwrap().answer_first(&first, b"").unwrap();
            match case {
                at if at < HANDSHAKE => second[at] ^= 0x80 >> (at % 8),
                c if c == HANDSHAKE => second = first,
                c if c == HANDSHAKE + 1 => second.truncate(HANDSHAKE - 1),
                // The answer to another first message.
                _ => {
                    let elsewhere = Handshake::new(&key, b"p").unwrap().write_first(b"").unwrap();
                    second = Handshake::new(&key, b"p").unwrap().answer_first(&elsewhere, b"").unwrap().1;
                }
            }
            assert!(build.read_second(&second).is_err(), "case {case}");
        }
    }

    /// Someone with the key who sends a point of small order, to know the
    /// secret of the connection in advance.
    #[test]
    fn a_public_key_of_small_order_is_refused() {
        let key = Key::of([7; 32]);
        for low in [0u8, 1] {
            let mut public = [0u8; 32];
            public[0] = low;
            let mut bad = Handshake::new(&key, b"p").unwrap();
            bad.mix_public(&public);
            let mut message = public.to_vec();
            bad.seal_payload(b"", &mut message).unwrap();
            let e = Handshake::new(&key, b"p").unwrap().answer_first(&message, b"").unwrap_err();
            assert!(e.contains("none"), "{e}");
        }
    }

    #[test]
    fn what_goes_in_comes_out() {
        let (build, worker) = pair();
        let long: Vec<u8> = (0..200_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
        let bytes = records(build, &[b"hello, ", b"", &long]);
        // Four records for `long`, one for the word, none for nothing.
        assert_eq!(bytes.len(), 7 + 200_000 + 5 * (2 + TAG));
        assert!(!bytes.windows(5).any(|w| w == b"hello"));
        let (out, r) = read_all(worker, &bytes);
        r.unwrap();
        assert_eq!(out, [b"hello, ", &long[..]].concat());
        // Two connections never send the same bytes.
        let again = records(pair().0, &[b"hello, "]);
        assert_ne!(again[..], bytes[..again.len()]);
    }

    #[test]
    fn records_changed_repeated_or_moved_end_the_stream() {
        // Records of 20 + 18 bytes.
        let parts: [&[u8]; 3] = [&[1; 20], &[2; 20], &[3; 20]];
        const R: usize = 38;
        type Change = fn(&mut Vec<u8>);
        let cases: Vec<(&str, usize, Change)> = vec![
            ("repeated", 1, |b| b.splice(R..R, b[..R].to_vec()).for_each(drop)),
            ("left out", 0, |b| b.drain(..R).for_each(drop)),
            ("moved", 0, |b| b[..2 * R].rotate_left(R)),
            ("replayed after the end", 3, |b| b.extend_from_within(..R)),
            ("noise after the end", 3, |b| b.extend([0, 30].iter().chain(&[9; 30]))),
            ("an empty record", 0, |b| b.splice(0..0, [0, 16].into_iter().chain([0; 16])).for_each(drop)),
            ("shorter than a tag", 0, |b| b.splice(0..0, [0, 3, 1, 2, 3]).for_each(drop)),
        ];
        for (name, whole, change) in cases {
            let (build, worker) = pair();
            let mut bytes = records(build, &parts);
            assert_eq!(bytes.len(), 3 * R);
            change(&mut bytes);
            let (out, r) = read_all(worker, &bytes);
            assert!(r.is_err(), "{name}");
            assert_eq!(out, parts[..whole].concat(), "{name}: only what was checked is given out");
        }
        // A bit changed anywhere: what comes before is right, and there is
        // an error.
        for at in 0..3 * R {
            let (build, worker) = pair();
            let mut bytes = records(build, &parts);
            bytes[at] ^= 1 << (at % 8);
            let (out, r) = read_all(worker, &bytes);
            assert!(r.is_err(), "byte {at}");
            assert_eq!(out, parts[..at / R].concat(), "byte {at}");
        }
        // Cut anywhere: an error, but between two records, where the frames
        // inside say whether something is missing.
        for cut in 0..3 * R {
            let (build, worker) = pair();
            let (out, r) = read_all(worker, &records(build, &parts)[..cut]);
            assert_eq!(r.is_ok(), cut % R == 0, "cut at {cut}");
            assert_eq!(out, parts[..cut / R].concat());
        }
    }

    #[test]
    fn a_record_serves_in_its_connection_and_its_direction_only() {
        let (build, _) = pair();
        let bytes = records(build, &[b"compile this"]);
        // Sent again to the worker in another connection.
        let (out, r) = read_all(pair().1, &bytes);
        assert!(r.is_err() && out.is_empty());
        // Sent back to the build.
        let (build, _) = pair();
        let mut c = build.of_build(io::Cursor::new(vec![]));
        c.write_all(b"compile this").unwrap();
        c.flush().unwrap();
        c.stream.set_position(0);
        let mut out = vec![];
        assert!(c.read_to_end(&mut out).is_err() && out.is_empty());
        // And nothing more is read or written once it failed.
        assert!(c.read(&mut [0; 4]).is_err() && c.write(b"x").is_err());
    }

    #[test]
    fn the_file_of_a_key() {
        let dir = std::env::temp_dir().join(format!("ryvex-key-{}", std::process::id()));
        let _ = ryvex_cache::remove_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        let key = Key::random().unwrap();
        key.write_new(&path).unwrap();
        assert_eq!(Key::read(&path).unwrap().0, key.0);
        assert_eq!(format!("{key:?}"), "Key(..)");
        // Never written over.
        assert!(Key::random().unwrap().write_new(&path).unwrap_err().contains("exists"));
        assert_eq!(Key::read(&path).unwrap().0, key.0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |m: u32| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            for open in [0o640, 0o604, 0o620, 0o644] {
                mode(open);
                assert!(Key::read(&path).unwrap_err().contains("chmod 600"), "{open:o}");
            }
            mode(0o400);
            Key::read(&path).unwrap();
            mode(0o600);
        }
        let hex = "ab".repeat(32);
        for bad in [
            String::new(),
            "secret".into(),
            hex.clone(),
            format!("{FILE_WORD} {}", &hex[1..]),
            format!("{FILE_WORD} {}", &hex[2..]),
            format!("{FILE_WORD} {hex}00"),
            format!("{FILE_WORD} {}", "0".repeat(64)),
            format!("{FILE_WORD} {hex} {}", "x".repeat(5000)),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(Key::read(&path).unwrap_err().contains("not a key"), "{bad}");
        }
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(Key::read(&path).unwrap_err().contains("not a key"));
        assert!(Key::read(&dir.join("none")).is_err());
        let _ = ryvex_cache::remove_all(&dir);
    }
}
