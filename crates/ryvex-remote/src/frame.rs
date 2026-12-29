//! What a build and a worker say to each other: the frames, who may speak to
//! whom, and which build of RYVEX each is.
//!
//! The protocol, over TCP: frames, each a header of 16 bytes (`RYVXDIST`,
//! the version of the protocol on 2 bytes, the kind of the frame, a byte of
//! zero, the length of the payload on 4 bytes, little-endian) and the
//! payload, of 256 MiB at most. One request, one answer per connection.
//! Every read and every write has a deadline. A frame that is not one
//! (another magic, another version, a length over the limit, a payload cut
//! short or damaged) is an error, never a panic, on both sides.
//!
//! Between machines, both sides have a key ([`crate::channel`]): the build
//! sends a frame `Hello` and the worker answers `Welcome`, the two messages
//! of a handshake that only the key makes right, then the request and its
//! answer go in an encrypted channel. A worker with a key answers nothing
//! else, a build with a key sends nothing else: neither falls back to the
//! clear. Without a key, a worker listens on this machine only (127.0.0.1,
//! ::1) and a build sends to this machine only, unless `--trusted-network`
//! says that the network is one where everybody may read the code and
//! change it.

use crate::channel::{Handshake, Key};
use ryvex_ir::binary::{Reader, Writer};
use ryvex_ir::reuse;
use std::cell::Cell;
use std::io::{self, Read, Seek, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The magic of a frame.
pub const MAGIC: &[u8; 8] = b"RYVXDIST";

/// The version of the protocol.
pub const PROTOCOL: u16 = 24;

/// The largest payload of a frame.
pub const MAX_FRAME: usize = 256 << 20;

/// The size of the header of a frame.
pub const HEADER: usize = 16;

/// The largest payload of a frame a build with a key reads in clear.
pub const MAX_WORD: usize = 4096;

/// The kind of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A batch of functions to compile.
    Request = 1,
    /// Their code.
    Compiled = 2,
    /// Why the worker does not compile them.
    Refused = 3,
    /// Which of these functions does the worker hold ([`Ask`])?
    Ask = 4,
    /// Their code ([`Held`]).
    Held = 5,
    /// Code for the worker to keep ([`Give`]).
    Give = 6,
    /// How many functions of it the worker keeps.
    Kept = 7,
    /// The first message of the handshake ([`crate::channel`]).
    Hello = 8,
    /// The second one.
    Welcome = 9,
    /// Does the worker hold the object of a unit of C, and is it free
    /// ([`crate::units`])?
    UnitAsk = 10,
    /// The object, or whether it is free.
    UnitState = 11,
    /// A unit of C to compile.
    Unit = 12,
    /// Its object.
    UnitMade = 13,
    /// A unit of LLVM IR to compile whole; the answer is that of
    /// [`Kind::Unit`].
    UnitIr = 14,
    /// A module of the IR of RYVEX to optimize and to compile
    /// ([`crate::module`]); the answer is that of [`Kind::Unit`].
    UnitModule = 15,
}

impl Kind {
    pub fn from_u8(b: u8) -> Option<Kind> {
        match b {
            1 => Some(Kind::Request),
            2 => Some(Kind::Compiled),
            3 => Some(Kind::Refused),
            4 => Some(Kind::Ask),
            5 => Some(Kind::Held),
            6 => Some(Kind::Give),
            7 => Some(Kind::Kept),
            8 => Some(Kind::Hello),
            9 => Some(Kind::Welcome),
            10 => Some(Kind::UnitAsk),
            11 => Some(Kind::UnitState),
            12 => Some(Kind::Unit),
            13 => Some(Kind::UnitMade),
            14 => Some(Kind::UnitIr),
            15 => Some(Kind::UnitModule),
            _ => None,
        }
    }
}

/// Writes a frame.
pub fn write_frame(w: &mut impl Write, kind: Kind, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame over the limit"));
    }
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8..10].copy_from_slice(&PROTOCOL.to_le_bytes());
    header[10] = kind as u8;
    header[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&header)?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_error(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "no answer in time (timed out)".into(),
        _ => format!("reading a frame: {e}"),
    }
}

/// Reads a frame of `max` bytes of payload at most.
pub fn read_frame(r: &mut impl Read, max: usize) -> Result<(Kind, Vec<u8>), String> {
    let (kind, len) = read_header(r)?;
    Ok((kind, read_payload(r, len, max)?))
}

/// Reads the header of a frame: its kind, and the length of its payload.
pub fn read_header(r: &mut impl Read) -> Result<(Kind, usize), String> {
    let mut header = [0u8; HEADER];
    r.read_exact(&mut header).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => "the connection closed before a whole frame header".to_string(),
        _ => read_error(e),
    })?;
    if &header[..8] != MAGIC {
        return Err("not a frame of RYVEX Distributed Compilation (bad magic)".into());
    }
    let version = u16::from_le_bytes([header[8], header[9]]);
    if version != PROTOCOL {
        return Err(format!("protocol version {version}, this RYVEX speaks version {PROTOCOL}"));
    }
    let kind = Kind::from_u8(header[10]).ok_or(format!("unknown kind of frame {}", header[10]))?;
    if header[11] != 0 {
        return Err("damaged frame header".into());
    }
    Ok((kind, u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize))
}

pub fn read_payload(r: &mut impl Read, len: usize, max: usize) -> Result<Vec<u8>, String> {
    if len > max {
        return Err(format!("a frame of {len} bytes, over the limit of {max}"));
    }
    // What is allocated grows with what really arrives, not with what the
    // header claims.
    let mut payload = Vec::with_capacity(len.min(1 << 20));
    r.take(len as u64).read_to_end(&mut payload).map_err(read_error)?;
    if payload.len() != len {
        return Err(format!("a frame cut short: {} of {len} bytes", payload.len()));
    }
    Ok(payload)
}

/// The payload of a frame `Refused`: why.
pub fn refusal(why: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(why);
    w.bytes
}

/// What a frame `Refused` says, fit for a terminal: it comes from another
/// machine.
pub fn reason(payload: &[u8]) -> String {
    let why = Reader::new(payload).str().unwrap_or_else(|_| "refused, damaged reason".into());
    printable(&why)
}

/// A text without its control characters, and not too long.
pub fn printable(text: &str) -> String {
    text.chars().take(600).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// A connection whose reads and writes end at a deadline, all of them
/// together: a peer that sends or takes a byte now and then does not hold
/// it for long.
pub struct Wire<'a> {
    pub stream: &'a TcpStream,
    pub deadline: &'a Cell<Instant>,
}

impl Wire<'_> {
    fn left(&self) -> io::Result<Duration> {
        let left = self.deadline.get().saturating_duration_since(Instant::now());
        if left.is_zero() { Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")) } else { Ok(left) }
    }
}

impl Read for Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        let mut s = self.stream;
        s.read(buf)
    }
}

impl Write for Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        let mut s = self.stream;
        s.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What both sides of a handshake must agree on: this protocol, in this
/// version.
pub fn prologue() -> Vec<u8> {
    [&MAGIC[..], &PROTOCOL.to_le_bytes(), b"build to worker"].concat()
}

/// The build a frame comes from: a worker answers its own only.
#[derive(Clone, Debug, PartialEq)]
pub struct Origin {
    pub fingerprint: String,
    pub target: String,
    pub level: u8,
}

impl Origin {
    pub fn write(&self, w: &mut Writer) {
        w.str(&self.fingerprint);
        w.str(&self.target);
        w.u8(self.level);
    }

    pub fn read(r: &mut Reader) -> Result<Origin, String> {
        let bad = |_| "a damaged request".to_string();
        Ok(Origin { fingerprint: r.str().map_err(bad)?, target: r.str().map_err(bad)?, level: r.u8().map_err(bad)? })
    }

    /// Whether this process is of the same build of RYVEX, or made from the
    /// same sources.
    pub fn check(&self) -> Result<(), String> {
        let expected = fingerprint(&self.target, self.level);
        if self.fingerprint == expected || self.fingerprint == fingerprint_of_sources(&self.target, self.level) {
            return Ok(());
        }
        Err(format!(
            "refused: the fingerprint of the request ({}) is not that of this worker for {} -O{} ({}): \
             another version or another build of RYVEX",
            short(&self.fingerprint),
            self.target,
            self.level,
            short(&expected)
        ))
    }
}

/// What tells the executable that runs from any other, computed once: the
/// identifier that the linker made of its contents (the note
/// `NT_GNU_BUILD_ID`) and its length, else its SHA-256, which takes longer
/// than what a small file of C is compiled in.
pub fn executable_digest() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| {
        let digest = || -> io::Result<String> {
            let mut file = std::fs::File::open(std::env::current_exe()?)?;
            if let Some(id) = build_id(&mut file)? {
                return Ok(format!("{} of {} bytes", ryvex_ir::sha256::to_hex(&id), file.metadata()?.len()));
            }
            file.seek(io::SeekFrom::Start(0))?;
            let mut h = ryvex_ir::sha256::Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(ryvex_ir::sha256::to_hex(&h.finish()))
        };
        // An executable that cannot be read matches no other.
        digest().unwrap_or_else(|e| format!("unreadable executable ({e}) of process {}", std::process::id()))
    })
}

/// The identifier of an ELF executable of 64 bits, little-endian, of 16
/// bytes at least; `None` for one that has none, and for the other files.
pub fn build_id(file: &mut (impl Read + Seek)) -> io::Result<Option<Vec<u8>>> {
    const PT_NOTE: u32 = 4;
    const NT_GNU_BUILD_ID: u32 = 3;
    let mut head = [0u8; 64];
    file.read_exact(&mut head)?;
    if head[..6] != [0x7f, b'E', b'L', b'F', 2, 1] {
        return Ok(None);
    }
    let word = |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let long = |b: &[u8], at: usize| u64::from(word(b, at)) | u64::from(word(b, at + 4)) << 32;
    let count = u16::from_le_bytes([head[56], head[57]]);
    if head[54..56] != [56, 0] {
        return Ok(None);
    }
    file.seek(io::SeekFrom::Start(long(&head, 32)))?;
    let mut segments = vec![0u8; 56 * usize::from(count)];
    file.read_exact(&mut segments)?;
    for s in segments.as_chunks::<56>().0.iter().filter(|s| word(*s, 0) == PT_NOTE) {
        let size = long(s, 32).min(1 << 16) as usize;
        file.seek(io::SeekFrom::Start(long(s, 8)))?;
        let mut notes = vec![0u8; size];
        file.read_exact(&mut notes)?;
        let mut rest = &notes[..];
        while rest.len() >= 12 {
            let (name, value) = (word(rest, 0) as usize, word(rest, 4) as usize);
            let (from, padded) = (12 + name.next_multiple_of(4), value.next_multiple_of(4));
            let Some(note) = rest.get(from..from + value) else { break };
            if word(rest, 8) == NT_GNU_BUILD_ID && rest[12..].starts_with(b"GNU\0") && value >= 16 {
                return Ok(Some(note.to_vec()));
            }
            rest = rest.get(from + padded..).unwrap_or_default();
        }
    }
    Ok(None)
}

/// The fingerprint of what a worker must be to compile for a build: the
/// protocol, the version and the executable of RYVEX, the target, the level.
pub fn fingerprint(target: &str, level: u8) -> String {
    reuse::key(&[
        b"ryvex-dist",
        &PROTOCOL.to_le_bytes(),
        reuse::VERSION.as_bytes(),
        executable_digest().as_bytes(),
        target.as_bytes(),
        &[level],
    ])
}

/// The fingerprint of what a worker must be to compile for a build that is
/// another executable than its own, the backend of rustc: made from the same
/// sources (those that make code, whose digest `build.rs` takes).
pub fn fingerprint_of_sources(target: &str, level: u8) -> String {
    reuse::key(&[
        b"ryvex-dist, sources",
        &PROTOCOL.to_le_bytes(),
        reuse::VERSION.as_bytes(),
        env!("RYVEX_SOURCES").as_bytes(),
        target.as_bytes(),
        &[level],
    ])
}

/// The start of a fingerprint, for a message (it may be anything).
pub fn short(s: &str) -> &str {
    s.char_indices().nth(12).map_or(s, |(at, _)| &s[..at])
}

/// The variable that names the file of the key.
pub const KEY_VARIABLE: &str = "RYVEX_WORKER_KEY";

/// The key of `--key FILE`, else of the file `RYVEX_WORKER_KEY` names. A
/// file that cannot be read is an error, and so is an empty variable:
/// someone wanted a key, and does without in no case.
pub fn read_key(option: Option<PathBuf>) -> Result<Option<Key>, String> {
    let path = match option.or_else(|| std::env::var_os(KEY_VARIABLE).map(PathBuf::from)) {
        None => return Ok(None),
        Some(path) => path,
    };
    if path.as_os_str().is_empty() {
        return Err(format!("the key: --key or {KEY_VARIABLE} is there and names no file"));
    }
    Key::read(&path).map(Some)
}

/// How a side speaks to the other: with a key, or in clear, with this
/// machine only unless the network is trusted.
#[derive(Clone, Debug, Default)]
pub struct Trust {
    pub key: Option<Key>,
    pub network: bool,
}

impl Trust {
    pub fn new(key: Option<Key>, network: bool) -> Result<Trust, String> {
        if key.is_some() && network {
            return Err(format!(
                "--trusted-network is to do without a key, and there is one (--key or {KEY_VARIABLE}): one or \
                 the other"
            ));
        }
        Ok(Trust { key, network })
    }

    /// Whether the clear is out of the question with this address.
    pub fn needs_key(&self, ip: IpAddr) -> bool {
        self.key.is_none() && !self.network && !ip.to_canonical().is_loopback()
    }
}

/// The options of a distributed build.
#[derive(Clone, Debug)]
pub struct Options {
    pub workers: Vec<String>,
    pub jobs: usize,
    pub timeout: Duration,
    pub trust: Trust,
}

/// Takes `--workers ADDR,ADDR`, `--key FILE`, `--trusted-network`,
/// `--jobs N` and `--worker-timeout S` out of the arguments; `None` without
/// workers.
pub fn take_options(args: &mut Vec<String>) -> Result<Option<Options>, String> {
    let trusted_network = args.iter().any(|a| a == "--trusted-network");
    args.retain(|a| a != "--trusted-network");
    let mut take = |name: &str| -> Result<Option<String>, String> {
        let Some(at) = args.iter().position(|a| a == name) else { return Ok(None) };
        if at + 1 >= args.len() {
            return Err(format!("{name} needs a value"));
        }
        let value = args.remove(at + 1);
        args.remove(at);
        Ok(Some(value))
    };
    let workers: Vec<String> = take("--workers")?
        .map(|list| list.split(',').filter(|s| !s.is_empty()).map(String::from).collect())
        .unwrap_or_default();
    let jobs = match take("--jobs")? {
        Some(n) => n.parse::<usize>().ok().filter(|&n| n <= 256).ok_or(format!("--jobs: {n} is not a count"))?,
        None => 0,
    };
    let timeout = match take("--worker-timeout")? {
        Some(s) => {
            let secs = s.parse::<f64>().ok().filter(|&x| x > 0.0 && x < 86400.0);
            Duration::from_secs_f64(secs.ok_or(format!("--worker-timeout: {s} is not a number of seconds"))?)
        }
        None => Duration::from_secs(120),
    };
    let key = take("--key")?.map(PathBuf::from);
    if workers.is_empty() {
        // The threads of --jobs are of this process: nothing leaves it.
        if key.is_some() || trusted_network {
            return Err("--key and --trusted-network say how to speak to the workers: with --workers ADDR,...".into());
        }
        return Ok((jobs > 0).then(|| Options { workers, jobs, timeout, trust: Trust::default() }));
    }
    let trust = Trust::new(read_key(key)?, trusted_network)?;
    Ok(Some(Options { workers, jobs, timeout, trust }))
}

/// Connects to a worker, at the first of its addresses that answers.
pub fn connect(addr: &str, trust: &Trust, deadline: Instant) -> Result<TcpStream, String> {
    let sockets: Vec<SocketAddr> = addr.to_socket_addrs().map_err(|e| format!("{addr}: {e}"))?.collect();
    let mut why = format!("{addr}: no address");
    for socket in &sockets {
        if trust.needs_key(socket.ip()) {
            why = format!(
                "no key, and {} is another machine: nothing is sent in clear (--key FILE or {KEY_VARIABLE}, or \
                 --trusted-network)",
                socket.ip()
            );
            continue;
        }
        let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(10));
        if left.is_zero() {
            return Err("cannot reach the worker in time (timed out)".into());
        }
        match TcpStream::connect_timeout(socket, left) {
            Ok(stream) => return Ok(stream),
            Err(e) => why = format!("cannot reach the worker: {e}"),
        }
    }
    Err(why)
}

/// Sends a frame to a worker and reads its answer, in an encrypted channel
/// when there is a key: in clear, nothing of the frame is sent then, and
/// nothing that is read is believed. A refusal is an error.
pub fn converse(
    addr: &str,
    trust: &Trust,
    kind: Kind,
    payload: &[u8],
    timeout: Duration,
) -> Result<(Kind, Vec<u8>), String> {
    let deadline = Cell::new(Instant::now() + timeout);
    let stream = connect(addr, trust, deadline.get())?;
    let _ = stream.set_nodelay(true);
    let mut wire = Wire { stream: &stream, deadline: &deadline };
    let sending = |e: io::Error| match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "the request is not taken in time (timed out)".into(),
        _ => format!("sending the request: {e}"),
    };
    let (kind, payload) = match &trust.key {
        None => {
            write_frame(&mut wire, kind, payload).map_err(sending)?;
            read_frame(&mut wire, MAX_FRAME)?
        }
        Some(key) => {
            let mut handshake = Handshake::new(key, &prologue())?;
            write_frame(&mut wire, Kind::Hello, &handshake.write_first(&[])?).map_err(sending)?;
            match read_frame(&mut wire, MAX_WORD)? {
                (Kind::Welcome, welcome) => {
                    handshake.read_second(&welcome).map_err(|e| format!("the worker: {e}"))?;
                }
                (Kind::Refused, why) => return Err(format!("{} (said in clear)", reason(&why))),
                (other, _) => return Err(format!("a frame of kind {other:?} in clear: nothing of it is used")),
            }
            let mut channel = handshake.of_build(wire);
            write_frame(&mut channel, kind, payload).map_err(sending)?;
            read_frame(&mut channel, MAX_FRAME)?
        }
    };
    match kind {
        Kind::Refused => Err(reason(&payload)),
        _ => Ok((kind, payload)),
    }
}

/// The code of a function, as a worker returns it: its key and the bytes
/// the cache keeps ([`ryvex_codegen::reuse::encode`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Compiled {
    pub name: String,
    pub key: String,
    pub code: Vec<u8>,
}

pub fn write_compiled(w: &mut Writer, all: &[Compiled]) {
    w.uint(all.len() as u64);
    for c in all {
        w.str(&c.name);
        w.str(&c.key);
        w.raw(&c.code);
    }
}

/// The code of functions, up to the end of `r`.
pub fn read_compiled(r: &mut Reader) -> Result<Vec<Compiled>, String> {
    let bad = |_| "a damaged answer".to_string();
    let n = r.count().map_err(bad)?;
    let mut out = vec![];
    for _ in 0..n {
        out.push(Compiled {
            name: r.str().map_err(bad)?,
            key: r.str().map_err(bad)?,
            code: r.raw().map_err(bad)?.to_vec(),
        });
    }
    if !r.at_end() {
        return Err("a damaged answer (bytes after its end)".into());
    }
    Ok(out)
}

pub fn compiled_to_bytes(all: &[Compiled]) -> Vec<u8> {
    let mut w = Writer::new();
    write_compiled(&mut w, all);
    w.bytes
}

pub fn compiled_from_bytes(bytes: &[u8]) -> Result<Vec<Compiled>, String> {
    read_compiled(&mut Reader::new(bytes))
}

/// The variable that names the workers of `ryvex cc`, `ryvex c++`, `ryvex
/// swiftc` and the backend of rustc, whose commands are those of a `make` or
/// of Cargo.
pub const WORKERS_VARIABLE: &str = "RYVEX_WORKERS";
