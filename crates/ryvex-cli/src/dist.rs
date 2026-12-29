//! RYVEX Distributed Compilation: the functions of a module compiled by
//! workers, on other machines or on this one, and gathered into the same
//! object, byte for byte, as a build that compiles them all here.
//!
//! The build reads and optimizes the whole module here: the optimizer works
//! on the module (inlining decides on all of it at -O2), so it stays in one
//! place, where its passes on each function run in threads of the build
//! ([`ryvex_opt::parallel`], `--jobs N`). What is spread is what comes
//! next, the machine code of each function. The backends already look up the code of each function in
//! the cache of an incremental build ([`ryvex_codegen::reuse`]), under a key
//! that is everything its compilation reads; before they compile, they now
//! say which keys they will look up ([`ryvex_ir::reuse::Cache::prefetch`]).
//! The cache of a distributed build answers by sending the functions that
//! no earlier build kept to the workers, in batches balanced by size, and
//! keeps what comes back. The backend then finds each function compiled,
//! and makes the object as always (for WebAssembly, a worker returns the
//! body of each function with its references to the module, which the
//! build writes as it puts the module together). A function that comes
//! back from no worker (a worker refused, failed, died or did not answer in
//! time) is compiled here, as without workers.
//!
//! What a worker gets for a batch is self-contained: the canonical binary
//! form ([`ryvex_ir::binary`]) of a module that holds the functions of the
//! batch, and of what their keys read of the rest of the module: each
//! function they name, with its signature and a body of one `trap` (only
//! whether it has a body is read), and each data object they name, with
//! its attributes and size (its bytes as zeros). The worker compiles that
//! module into an object with the same backend, and answers with the code
//! of the functions of the batch and their keys, in the form the cache
//! keeps them (relocations included). A key is the SHA-256 of what the code
//! depends on: the build takes an answer only under the key it computed
//! itself, so code made from anything else than what it would have
//! compiled is never used.
//!
//! A worker compiles only for a build of RYVEX that is its own: each request
//! carries a fingerprint of the version, of the executable (its SHA-256),
//! of the target and of the level, and a worker refuses a request whose
//! fingerprint is not the one it computes.
//!
//! The workers share what they keep ([`crate::worker_cache`]). Before it
//! sends anything, a build asks each of them which of its functions they
//! hold ([`Ask`]), and takes those; the rest goes in batches to the workers
//! that answered. When it is done, it gives the workers what it compiled
//! itself ([`Give`]), each function to one of them: a build on another
//! machine, which asks them all, finds it.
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
//!
//! What a peer can do. Without the key: nothing but keep connections busy
//! (64 at most, for 20 s each) and make the two sides refuse each other.
//! The code a worker returns is run in the end, and only the worker says
//! that it is the code of the key it is under: a build believes it because
//! the worker has the key of the channel. So whoever has the key can put
//! code of theirs in the builds that use their worker, and in those that
//! use a worker they gave it to; `--own-code-only` makes a worker keep what
//! it compiled itself and nothing else, which leaves the first only. A
//! worker without a key takes no code from builds: on a machine with
//! several users, any of them can reach it.

use crate::channel::{self, Handshake, Key};
use crate::settings::Settings;
use crate::unit;
use crate::worker_cache::{self, WorkerCache};
use ryvex_codegen::Target;
use ryvex_ir::binary::{self, Reader, Writer};
use ryvex_ir::reuse::{self, Cache, Stage};
use ryvex_ir::{Function, Module, Term};
use std::cell::{Cell, RefCell};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const HELP: &str = "\
ryvex worker: compile functions, and whole files of C, for the builds of other
machines

  ryvex worker --new-key FILE     make a key, in a new file only you can read
  ryvex worker --listen ADDR      wait for builds on ADDR (such as 0.0.0.0:7070, or
                                  127.0.0.1:0 for a free port, which it prints)
               [--key FILE]...    serve the builds that have this key, or one of
                                  these, and them only
               [--threads N]      compile N batches at once (default: the cores)
               [--cache DIR]      keep what it compiled in DIR too (below)

A build sends the functions of a module to workers:

  ryvex ir build FILE --workers HOST:PORT,HOST:PORT [--key FILE] [--jobs N]
                      [--worker-timeout S]

--jobs N adds N workers in threads of the build itself (and reads, verifies
and optimizes the module in N threads). The module is
optimized where the build runs; the workers compile the machine code of its
functions (for wasm32, their bodies), in batches balanced by size, and the
build gathers it: the executable is the same, byte for byte, as a build
without workers. What no worker returns (refused, failed, too slow: 120 s by
default) is compiled where the build runs. Functions an earlier build kept in
the cache (RYVEX_CACHE) are not sent.

  ryvex cc --workers HOST:PORT,HOST:PORT [--key FILE] [--worker-timeout S] ...
  RYVEX_WORKERS=HOST:PORT,HOST:PORT make -j16 CC='ryvex cc'

The preprocessor runs where the build does, and a worker that is free makes the
object of each file, -g included: the same, byte for byte. When every worker
compiles as much as it can, when one fails, and when there is an error or a
warning to show, the file is compiled where the build runs. A file that a
worker compiled already comes back at once, for any machine that builds it. The
build links. RYVEX_EXPLAIN=1 says who compiled each file.

On other machines: copy the file of the key to each (scp, say; mode 600) and
give it to the workers and to the builds, by --key FILE or by RYVEX_WORKER_KEY,
the name of the file. What they say to each other is then encrypted, and each
knows that the other has the key; a build and a worker of which one has no key,
or another one, refuse each other, and never go on in clear. Without a key, a
worker listens on this machine only, and a build sends to this machine only.
  --trusted-network               do without a key on other machines (worker and
                                  build): whoever is on the network can read the
                                  code, and put theirs in what you build
Whoever has the key can do that too: give it to machines you trust. With a key
for each machine (--key several times, for the worker), the worker says whose
build it serves, and a machine that is no longer trusted is left out by its key
alone.

A worker keeps the code it compiled, under the key the build computes for
each function: a build asks the workers which of its functions they hold before
it sends the others, and is answered without compiling them again. A build
gives the workers with a key what it compiled itself (what no worker returned,
what its --jobs compiled): a build on another machine then finds it.

  --cache-memory SIZE             what it keeps in memory (256M by default; 0: nothing)
  --cache DIR                     keep it in DIR too: an empty or new directory, or
                                  one a worker kept before; swept when the worker
                                  starts, once a minute and when it stops
  --cache-life POLICY             how long DIR keeps it, as RYVEX_CACHE: ephemeral
                                  (default: DIR is destroyed when the worker stops),
                                  a lifetime of 7d at most after the last use (ttl=2h),
                                  session, or off (nothing kept, in memory neither)
  --cache-max SIZE                the budget of DIR (RYVEX_CACHE_MAX, 2G by default)
  --own-code-only                 keep only what this worker compiled: nothing that
                                  builds give

What DIR gives is checked (a SHA-256 of each entry, and the code must be that
of the function asked for): a damaged entry is compiled again.

A worker compiles only for its own build of RYVEX: same version, same
executable, and the target and the level of the request.
";

/// The magic of a frame.
pub const MAGIC: &[u8; 8] = b"RYVXDIST";
/// The version of the protocol.
pub const PROTOCOL: u16 = 24;
/// The largest payload of a frame.
pub const MAX_FRAME: usize = 256 << 20;
/// The size of the header of a frame.
const HEADER: usize = 16;
/// How long a worker waits for the whole of a request, and for the
/// client to take its answer.
const WORKER_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a build has to show that it has the key of the worker, and a
/// worker to say goodbye to one it refuses.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a build waits to know what a worker holds, at most (less when
/// `--worker-timeout` is less).
const ASK_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the end of a build waits for a worker to take what it gives.
const GIVE_TIMEOUT: Duration = Duration::from_secs(20);
/// The largest payload of a frame a build with a key reads in clear.
const MAX_WORD: usize = 4096;
/// The code a build gives to a worker at the end, at most.
const MAX_GIFT: usize = 64 << 20;
/// How many connections a worker serves at once; more are refused.
const MAX_CONNECTIONS: usize = 64;
/// How long a worker that is stopped waits for the requests under way.
const STOP_GRACE: Duration = Duration::from_secs(10);
/// The stack of a thread that compiles (deep functions recurse).
const STACK: usize = 256 << 20;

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
    /// ([`crate::unit`])?
    UnitAsk = 10,
    /// The object, or whether it is free.
    UnitState = 11,
    /// A unit of C to compile.
    Unit = 12,
    /// Its object.
    UnitMade = 13,
    /// A unit of LLVM IR to compile whole; the answer is that of [`Kind::Unit`].
    UnitIr = 14,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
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

fn read_error(e: io::Error) -> String {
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
fn read_header(r: &mut impl Read) -> Result<(Kind, usize), String> {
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

fn read_payload(r: &mut impl Read, len: usize, max: usize) -> Result<Vec<u8>, String> {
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
fn refusal(why: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.str(why);
    w.bytes
}

/// What a frame `Refused` says, fit for a terminal: it comes from another
/// machine.
fn reason(payload: &[u8]) -> String {
    let why = Reader::new(payload).str().unwrap_or_else(|_| "refused, damaged reason".into());
    printable(&why)
}

/// A text without its control characters, and not too long.
fn printable(text: &str) -> String {
    text.chars().take(600).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// A batch of functions to compile.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub fingerprint: String,
    pub target: String,
    pub level: u8,
    /// What the options of the build set for the backend: the keys have it
    /// all.
    pub settings: Settings,
    /// The backend whose keys the client computed.
    pub backend: String,
    /// The module, in the binary form.
    pub module: Vec<u8>,
    /// The functions to compile; the module holds their bodies.
    pub names: Vec<String>,
}

impl Request {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(&self.fingerprint);
        w.str(&self.target);
        w.u8(self.level);
        w.raw(self.settings.bytes());
        w.str(&self.backend);
        w.raw(&self.module);
        w.uint(self.names.len() as u64);
        for n in &self.names {
            w.str(n);
        }
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Request, String> {
        let r = &mut Reader::new(bytes);
        let bad = |_| "a damaged request".to_string();
        let fingerprint = r.str().map_err(bad)?;
        let target = r.str().map_err(bad)?;
        let level = r.u8().map_err(bad)?;
        let settings = Settings::of_bytes(r.raw().map_err(bad)?.to_vec());
        let backend = r.str().map_err(bad)?;
        let module = r.raw().map_err(bad)?.to_vec();
        let n = r.count().map_err(bad)?;
        let names = (0..n).map(|_| r.str().map_err(bad)).collect::<Result<_, _>>()?;
        if !r.at_end() {
            return Err("a damaged request (bytes after its end)".into());
        }
        Ok(Request { fingerprint, target, level, settings, backend, module, names })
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

fn write_compiled(w: &mut Writer, all: &[Compiled]) {
    w.uint(all.len() as u64);
    for c in all {
        w.str(&c.name);
        w.str(&c.key);
        w.raw(&c.code);
    }
}

/// The code of functions, up to the end of `r`.
fn read_compiled(r: &mut Reader) -> Result<Vec<Compiled>, String> {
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

    /// Whether this process is of the same build of RYVEX.
    pub fn check(&self) -> Result<(), String> {
        let expected = fingerprint(&self.target, self.level);
        if self.fingerprint == expected {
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

/// Which functions a build is about to compile: the worker answers with the
/// code of those it holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    pub origin: Origin,
    /// The name and the key of each.
    pub wanted: Vec<(String, String)>,
}

impl Ask {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        w.uint(self.wanted.len() as u64);
        for (name, key) in &self.wanted {
            w.str(name);
            w.str(key);
        }
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Ask, String> {
        let r = &mut Reader::new(bytes);
        let bad = |_| "a damaged request".to_string();
        let origin = Origin::read(r)?;
        let n = r.count().map_err(bad)?;
        let mut wanted = vec![];
        for _ in 0..n {
            wanted.push((r.str().map_err(bad)?, r.str().map_err(bad)?));
        }
        if !r.at_end() {
            return Err("a damaged request (bytes after its end)".into());
        }
        Ok(Ask { origin, wanted })
    }
}

/// What a worker holds of what it was asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct Held {
    /// Whether the worker keeps what builds give it ([`Give`]).
    pub takes: bool,
    pub code: Vec<Compiled>,
}

impl Held {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bool(self.takes);
        write_compiled(&mut w, &self.code);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Held, String> {
        let r = &mut Reader::new(bytes);
        let takes = r.bool().map_err(|_| "a damaged answer")?;
        Ok(Held { takes, code: read_compiled(r)? })
    }
}

/// Code a build compiled, for the worker to keep.
#[derive(Clone, Debug, PartialEq)]
pub struct Give {
    pub origin: Origin,
    pub code: Vec<Compiled>,
}

impl Give {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        write_compiled(&mut w, &self.code);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Give, String> {
        let r = &mut Reader::new(bytes);
        Ok(Give { origin: Origin::read(r)?, code: read_compiled(r)? })
    }
}

/// What tells the executable that runs from any other, computed once: the
/// identifier that the linker made of its contents (the note
/// `NT_GNU_BUILD_ID`) and its length, else its SHA-256, which takes longer
/// than what a small file of C is compiled in.
fn executable_digest() -> &'static str {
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
fn build_id(file: &mut (impl Read + Seek)) -> io::Result<Option<Vec<u8>>> {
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

/// A function with the signature and attributes of `f`, and a body of one
/// `trap` when `f` has one: what the key of a caller reads of it.
fn stub(f: &Function) -> Function {
    let mut s = f.clone();
    s.insts.clear();
    s.blocks.clear();
    // Its funclets stay with it.
    (s.funclets, s.funclet) = (None, None);
    if !f.blocks.is_empty() {
        let b = s.add_block();
        s.block_mut(b).term = Term::Trap;
    }
    s
}

/// The module a worker gets to compile the functions of `module` at
/// `chosen`: those, and what their keys read of the rest.
pub fn prune(module: &Module, chosen: &[usize]) -> Module {
    let chosen_set: HashSet<usize> = chosen.iter().copied().collect();
    let mut named: HashSet<&str> = HashSet::new();
    for &i in chosen {
        named.extend(ryvex_codegen::reuse::symbols(&module.functions[i]));
    }
    // What another name stands for goes with it.
    let mut out = Module {
        aliases: module.aliases.iter().filter(|a| named.contains(a.name.as_str())).cloned().collect(),
        weak_refs: module.weak_refs.iter().filter(|w| named.contains(w.as_str())).cloned().collect(),
        fixed: module.fixed.iter().filter(|w| named.contains(w.as_str())).cloned().collect(),
        ..Default::default()
    };
    named.extend(
        module
            .aliases
            .iter()
            .filter(|a| named.contains(a.name.as_str()))
            .map(|a| a.target.as_str())
            .collect::<Vec<_>>(),
    );
    // The first function of a name is the one keys read.
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, f) in module.functions.iter().enumerate() {
        let first = seen.insert(f.name.as_str());
        if chosen_set.contains(&i) {
            out.functions.push(f.clone());
        } else if first && named.contains(f.name.as_str()) {
            out.functions.push(stub(f));
        }
    }
    let mut seen_data: HashSet<&str> = HashSet::new();
    for d in &module.data {
        if named.contains(d.name.as_str()) && !seen.contains(d.name.as_str()) && seen_data.insert(d.name.as_str()) {
            let mut d = d.clone();
            d.zeros = d.size();
            d.bytes.clear();
            d.relocs.clear();
            out.data.push(d);
        }
    }
    out
}

/// The code of a function of a request: its key, its bytes, and whether
/// the worker had kept it.
type Gathered = (String, Vec<u8>, bool);

/// The cache of a worker for one request: the code of the functions of the
/// request is looked up in what the worker keeps ([`WorkerCache`]), and what
/// the backend finds there or compiles for them is gathered for the answer.
struct Recording {
    names: HashSet<String>,
    backend: RefCell<Option<String>>,
    /// The code of each function of the request, by name.
    code: RefCell<HashMap<String, Gathered>>,
    kept: Arc<WorkerCache>,
    fingerprint: String,
}

impl Cache for Recording {
    fn get(&self, stage: Stage, name: &str, key: &str) -> Option<Vec<u8>> {
        if stage != Stage::Code || !self.names.contains(name) {
            return None;
        }
        let bytes = kept_code(&self.kept, &self.fingerprint, name, key)?;
        self.code.borrow_mut().entry(name.to_string()).or_insert_with(|| (key.to_string(), bytes.clone(), true));
        Some(bytes)
    }

    fn put(&self, stage: Stage, name: &str, key: &str, value: &[u8]) {
        if stage == Stage::Code && self.names.contains(name) {
            let mut code = self.code.borrow_mut();
            // What the backend compiles wins over what it was given and
            // did not take.
            match code.get(name) {
                Some((_, _, false)) => {}
                _ => {
                    code.insert(name.to_string(), (key.to_string(), value.to_vec(), false));
                }
            }
        }
    }

    fn wants_prefetch(&self) -> bool {
        true
    }

    fn prefetch(&self, _: &Module, backend: &str, _: &[(usize, String)]) {
        *self.backend.borrow_mut() = Some(backend.to_string());
    }
}

/// Whether `code` is code, and that of the function `name`.
fn is_code_of(name: &str, code: &[u8]) -> bool {
    ryvex_codegen::reuse::decode(code).is_ok_and(|(f, _)| f.name == name)
}

/// What the worker keeps under a key, when it is the code of that function:
/// anything else is compiled again.
fn kept_code(kept: &WorkerCache, fingerprint: &str, name: &str, key: &str) -> Option<Vec<u8>> {
    kept.get(&worker_cache::entry_key(fingerprint, key)).filter(|code| is_code_of(name, code))
}

fn level_of(b: u8) -> Option<ryvex_opt::Level> {
    match b {
        0 => Some(ryvex_opt::Level::O0),
        1 => Some(ryvex_opt::Level::O1),
        2 => Some(ryvex_opt::Level::O2),
        _ => None,
    }
}

/// What a worker that keeps nothing does with a request.
#[cfg(test)]
pub fn compile_request(req: &Request) -> Result<Vec<Compiled>, String> {
    compile_request_with(req, &Arc::new(WorkerCache::none())).map(|(all, _)| all)
}

/// What a worker does with a request, with what it keeps: the code of the
/// functions, and for each, whether the worker had kept it (what it
/// compiled is kept in memory now; [`answer_with`] says what to write to
/// its directory).
pub fn compile_request_with(req: &Request, kept: &Arc<WorkerCache>) -> Result<(Vec<Compiled>, Vec<bool>), String> {
    let target = Target::parse(&req.target).ok_or(format!("unknown target {}", req.target))?;
    if !crate::incremental::per_function(target) {
        return Err(format!("{}: its backend does not compile function by function", target.name()));
    }
    level_of(req.level).ok_or(format!("unknown level {}", req.level))?;
    Origin { fingerprint: req.fingerprint.clone(), target: req.target.clone(), level: req.level }.check()?;
    req.settings.with(|| compile_with_settings(req, target, kept))
}

/// [`compile_request_with`], once the settings of the request are those of
/// this thread.
fn compile_with_settings(
    req: &Request,
    target: Target,
    kept: &Arc<WorkerCache>,
) -> Result<(Vec<Compiled>, Vec<bool>), String> {
    let m = binary::read_module(&req.module).map_err(|e| format!("the module of the request: {e}"))?;
    ryvex_ir::verify::module(&m).map_err(|e| format!("the module of the request: {e}"))?;
    let names: HashSet<String> = req.names.iter().cloned().collect();
    for name in &names {
        match m.function(name) {
            Some(f) if !f.blocks.is_empty() => {}
            _ => return Err(format!("the request asks for @{name}, which its module does not define")),
        }
    }
    let recording = Rc::new(Recording {
        names,
        backend: RefCell::new(None),
        code: RefCell::new(HashMap::new()),
        kept: kept.clone(),
        fingerprint: req.fingerprint.clone(),
    });
    let compiled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reuse::with(recording.clone(), || crate::targets::compile_functions(&m, target))
    }));
    match compiled {
        Err(_) => return Err("the backend failed (a panic) on the module of the request".into()),
        Ok(Err(e)) => return Err(format!("the backend: {}", e.0)),
        Ok(Ok(_object)) => {}
    }
    let backend = recording.backend.borrow().clone().unwrap_or_default();
    if backend != req.backend {
        return Err(format!("the backend of {} here is {backend}, not {}", req.target, req.backend));
    }
    let mut code = recording.code.borrow_mut();
    let (mut out, mut from_cache) = (vec![], vec![]);
    for name in &req.names {
        if let Some((key, bytes, was_kept)) = code.remove(name) {
            if !was_kept {
                kept.put(&worker_cache::entry_key(&req.fingerprint, &key), &bytes);
            }
            out.push(Compiled { name: name.clone(), key, code: bytes });
            from_cache.push(was_kept);
        }
    }
    Ok((out, from_cache))
}

/// The start of a fingerprint, for a message (it may be anything).
fn short(s: &str) -> &str {
    s.char_indices().nth(12).map_or(s, |(at, _)| &s[..at])
}

/// What a worker did with a frame, for its log.
#[derive(Clone, Debug, PartialEq)]
pub enum Done {
    /// It gave the code of `functions`, of which it had kept `from_cache`.
    Compiled {
        functions: usize,
        from_cache: usize,
    },
    /// It held `held` of the functions it was `asked` for.
    Held {
        held: usize,
        asked: usize,
    },
    /// It keeps `kept` more functions of those it was given.
    Kept {
        kept: usize,
        given: usize,
    },
    /// It said whether it holds a unit, and whether it is free.
    UnitState {
        held: bool,
        free: bool,
    },
    /// It gave the object of a unit, or let the build compile it
    /// (`made`).
    Unit {
        made: bool,
        from_cache: bool,
    },
    Refused,
}

/// The answer of a worker to a frame.
pub struct Answer {
    pub kind: Kind,
    pub payload: Vec<u8>,
    /// What to write to the directory of the cache, once the build has its
    /// answer: the key of the entry, the name of the function, its code.
    pub entries: Vec<(String, String, Vec<u8>)>,
    pub done: Done,
}

impl Answer {
    fn refused(why: &str) -> Answer {
        Answer { kind: Kind::Refused, payload: refusal(why), entries: vec![], done: Done::Refused }
    }
}

/// The answer of a worker that keeps nothing to a frame: never a panic.
#[cfg(test)]
pub fn answer(kind: Kind, payload: &[u8]) -> (Kind, Vec<u8>) {
    let answer = answer_with(kind, payload, &Arc::new(WorkerCache::none()), false, true);
    (answer.kind, answer.payload)
}

/// The answer of a worker to a frame, with what it keeps, whether it
/// `takes` what builds give, and whether it is `free` to compile more: never
/// a panic.
pub fn answer_with(kind: Kind, payload: &[u8], kept: &Arc<WorkerCache>, takes: bool, free: bool) -> Answer {
    let answer = match kind {
        Kind::Request => answer_request(payload, kept),
        Kind::Ask => answer_ask(payload, kept, takes),
        Kind::Give => answer_give(payload, kept, takes),
        Kind::UnitAsk => unit::answer_question(payload, kept, free),
        Kind::Unit => unit::answer_unit(payload, kept),
        Kind::UnitIr => unit::answer_ir(payload, kept),
        _ => Err(format!("a worker answers requests, not frames of kind {kind:?}")),
    };
    answer.unwrap_or_else(|e| Answer::refused(&e))
}

fn answer_request(payload: &[u8], kept: &Arc<WorkerCache>) -> Result<Answer, String> {
    let req = Request::from_bytes(payload)?;
    let (all, from_cache) = compile_request_with(&req, kept)?;
    let mut entries = vec![];
    for (c, &was_kept) in all.iter().zip(&from_cache) {
        if !was_kept && kept.keeps() {
            entries.push((worker_cache::entry_key(&req.fingerprint, &c.key), c.name.clone(), c.code.clone()));
        }
    }
    let from_cache = from_cache.iter().filter(|&&k| k).count();
    Ok(Answer {
        kind: Kind::Compiled,
        payload: compiled_to_bytes(&all),
        entries,
        done: Done::Compiled { functions: all.len(), from_cache },
    })
}

/// What the worker holds of what a build asks for; compiles nothing.
fn answer_ask(payload: &[u8], kept: &Arc<WorkerCache>, takes: bool) -> Result<Answer, String> {
    let ask = Ask::from_bytes(payload)?;
    ask.origin.check()?;
    let mut held = Held { takes, code: vec![] };
    let mut seen = HashSet::new();
    // Room for the names, the keys and the lengths of a frame.
    let mut room = MAX_FRAME - (1 << 20);
    for (name, key) in &ask.wanted {
        if !seen.insert(key) {
            continue;
        }
        let Some(code) = kept_code(kept, &ask.origin.fingerprint, name, key) else { continue };
        let size = name.len() + key.len() + code.len() + 32;
        // What does not fit is compiled, as what is not held.
        if size <= room {
            room -= size;
            held.code.push(Compiled { name: name.clone(), key: key.clone(), code });
        }
    }
    let done = Done::Held { held: held.code.len(), asked: ask.wanted.len() };
    Ok(Answer { kind: Kind::Held, payload: held.to_bytes(), entries: vec![], done })
}

/// Keeps what a build gives: code of the functions it names, under keys the
/// worker holds nothing for. What it holds already stays: nothing it
/// compiled is replaced by what it is given.
fn answer_give(payload: &[u8], kept: &Arc<WorkerCache>, takes: bool) -> Result<Answer, String> {
    if !takes {
        return Err("this worker keeps nothing that builds give".into());
    }
    let give = Give::from_bytes(payload)?;
    give.origin.check()?;
    let given = give.code.len();
    let mut entries = vec![];
    for c in give.code {
        let is_key = c.key.len() == 64 && c.key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if is_key
            && is_code_of(&c.name, &c.code)
            && kept_code(kept, &give.origin.fingerprint, &c.name, &c.key).is_none()
        {
            let entry = worker_cache::entry_key(&give.origin.fingerprint, &c.key);
            kept.put(&entry, &c.code);
            entries.push((entry, c.name, c.code));
        }
    }
    let mut w = Writer::new();
    w.uint(entries.len() as u64);
    let done = Done::Kept { kept: entries.len(), given };
    Ok(Answer { kind: Kind::Kept, payload: w.bytes, entries, done })
}

/// How many compile at once.
struct Slots {
    free: Mutex<usize>,
    freed: Condvar,
}

impl Slots {
    fn take(&self) {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *free == 0 {
            free = self.freed.wait(free).unwrap_or_else(|e| e.into_inner());
        }
        *free -= 1;
    }

    /// Whether one more would compile at once.
    fn any(&self) -> bool {
        *self.free.lock().unwrap_or_else(|e| e.into_inner()) > 0
    }

    fn give(&self) {
        *self.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.freed.notify_one();
    }
}

/// A connection whose reads and writes end at a deadline, all of them
/// together: a peer that sends or takes a byte now and then does not hold
/// it for long.
struct Wire<'a> {
    stream: &'a TcpStream,
    deadline: &'a Cell<Instant>,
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
fn prologue() -> Vec<u8> {
    [&MAGIC[..], &PROTOCOL.to_le_bytes(), b"build to worker"].concat()
}

/// What a worker serves its builds with.
pub struct Service {
    slots: Slots,
    kept: Arc<WorkerCache>,
    /// The keys of its builds, each with the name of its file; none: it
    /// speaks in clear.
    keys: Vec<(String, Key)>,
    /// Whether it keeps what builds give.
    takes: bool,
    quiet: bool,
}

impl Service {
    /// `threads` compile at once. What builds give is kept from those that
    /// have a key only, and not with `own_code_only`.
    pub fn new(
        threads: usize,
        kept: Arc<WorkerCache>,
        keys: Vec<(String, Key)>,
        own_code_only: bool,
        quiet: bool,
    ) -> Service {
        let takes = !keys.is_empty() && kept.keeps() && !own_code_only;
        let slots = Slots { free: Mutex::new(threads.max(1)), freed: Condvar::new() };
        Service { slots, kept, keys, takes, quiet }
    }

    fn say(&self, line: String) {
        if !self.quiet {
            eprintln!("     ryvex worker: {line}");
        }
    }

    /// Serves one connection: one request, one answer.
    fn connection(&self, stream: &TcpStream) {
        let _ = stream.set_nodelay(true);
        let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".into());
        if let Err(why) = self.talk(stream, &peer) {
            self.say(format!("refused {peer}: {}", printable(&why)));
            say_goodbye(stream, &why);
        }
    }

    /// Reads the request, in clear or in a channel as the worker has a key
    /// or not, and answers it. An error is why nothing was read: it is said
    /// in clear, to a peer that did not show that it has the key.
    fn talk(&self, stream: &TcpStream, peer: &str) -> Result<(), String> {
        let deadline = Cell::new(Instant::now() + WORKER_TIMEOUT);
        let mut wire = Wire { stream, deadline: &deadline };
        if self.keys.is_empty() {
            let (kind, len) = read_header(&mut wire)?;
            if kind == Kind::Hello {
                return Err(
                    "this worker has no key, and the build has one: give the worker its key (--key FILE)".into()
                );
            }
            let payload = read_payload(&mut wire, len, MAX_FRAME)?;
            self.answer(&mut wire, &deadline, peer, kind, &payload);
            return Ok(());
        }
        // Until it has shown the key, a peer has little time and little room.
        deadline.set(Instant::now() + HANDSHAKE_TIMEOUT);
        let (kind, len) = read_header(&mut wire)?;
        if kind != Kind::Hello {
            return Err("this worker has a key, and the build gave none: give the build the key of the worker \
                        (--key FILE)"
                .into());
        }
        let hello = read_payload(&mut wire, len, channel::HANDSHAKE)?;
        // The key of the build is the one its message is right for.
        let mut found = Err("no key".to_string());
        for (name, key) in &self.keys {
            let mut handshake = Handshake::new(key, &prologue())?;
            found = handshake.answer_first(&hello, &[]).map(|(_, welcome)| (name, handshake, welcome));
            if found.is_ok() {
                break;
            }
        }
        let (name, handshake, welcome) = found.map_err(|e| format!("the build: {e}"))?;
        let peer = if self.keys.len() > 1 { &format!("{peer} (the key {name})") } else { peer };
        write_frame(&mut wire, Kind::Welcome, &welcome).map_err(|e| format!("the handshake: {e}"))?;
        deadline.set(Instant::now() + WORKER_TIMEOUT);
        let mut channel = handshake.of_worker(wire);
        match read_frame(&mut channel, MAX_FRAME) {
            Ok((kind, payload)) => self.answer(&mut channel, &deadline, peer, kind, &payload),
            Err(e) => {
                // In the channel, or not at all when it is broken.
                self.say(format!("refused {peer}: {}", printable(&e)));
                let _ = write_frame(&mut channel, Kind::Refused, &refusal(&e));
            }
        }
        Ok(())
    }

    fn answer(&self, to: &mut impl Write, deadline: &Cell<Instant>, peer: &str, kind: Kind, payload: &[u8]) {
        let started = Instant::now();
        // Looking up and keeping cost little: only what compiles waits.
        let compiles = matches!(kind, Kind::Request | Kind::Unit | Kind::UnitIr);
        if compiles {
            self.slots.take();
        }
        let answer = answer_with(kind, payload, &self.kept, self.takes, self.slots.any());
        if compiles {
            self.slots.give();
        }
        self.say(match answer.done {
            Done::Refused => format!("refused {peer}: {}", reason(&answer.payload)),
            Done::Compiled { functions, from_cache } => {
                let seconds = started.elapsed().as_secs_f64();
                format!("{functions} functions for {peer} in {seconds:.2}s, {from_cache} from its cache")
            }
            Done::Held { held, asked } => format!("held {held} of the {asked} functions {peer} asks for"),
            Done::Kept { kept, given } => format!("keeps {kept} of the {given} functions {peer} gives"),
            Done::UnitState { held: true, .. } => format!("held the unit {peer} asks for"),
            Done::UnitState { free, .. } => format!("is {} for {peer}", if free { "free" } else { "busy" }),
            Done::Unit { made, from_cache } => {
                let seconds = started.elapsed().as_secs_f64();
                let what = match (made, from_cache) {
                    (true, true) => "from its cache",
                    (true, false) => "compiled",
                    (false, _) => "left to the build, for what is to be said of it",
                };
                format!("a unit for {peer} in {seconds:.2}s, {what}")
            }
        });
        // As long for the build to take the answer as it had to ask.
        deadline.set(Instant::now() + WORKER_TIMEOUT);
        let _ = write_frame(to, answer.kind, &answer.payload);
        // Written once the build has its answer.
        self.kept.write(&answer.entries);
    }
}

/// Says in clear why a peer is refused. What it still sends is read and
/// thrown away for a while: closed on unread bytes, the connection would be
/// reset, and the reason lost.
fn say_goodbye(stream: &TcpStream, why: &str) {
    let deadline = Cell::new(Instant::now() + HANDSHAKE_TIMEOUT);
    let mut wire = Wire { stream, deadline: &deadline };
    if write_frame(&mut wire, Kind::Refused, &refusal(why)).is_ok() {
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = io::copy(&mut wire.take(MAX_FRAME as u64), &mut io::sink());
    }
}

/// Serves the connections of `listener`.
pub fn serve(listener: TcpListener, service: Service) {
    let service = Arc::new(service);
    let open = Arc::new(AtomicUsize::new(0));
    // The listener is polled, so that a stop signal (Ctrl-C, SIGTERM) ends
    // the worker: RYVEX notes those signals instead of dying of them.
    let _ = listener.set_nonblocking(true);
    loop {
        if ryvex_cache::interrupt::interrupted() {
            // The requests under way are answered (and what they compiled
            // kept), for a while.
            let started = Instant::now();
            while open.load(Ordering::SeqCst) > 0 && started.elapsed() < STOP_GRACE {
                std::thread::sleep(Duration::from_millis(10));
            }
            return;
        }
        service.kept.sweep_if_due();
        let Ok((mut stream, _)) = listener.accept() else {
            // Nothing yet (or a connection that failed before it was
            // accepted).
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        if stream.set_nonblocking(false).is_err() {
            continue;
        }
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let _ = write_frame(&mut stream, Kind::Refused, &refusal("the worker is busy"));
            continue;
        }
        let (service, still_open) = (service.clone(), open.clone());
        let spawned = std::thread::Builder::new().name("ryvex-worker".into()).stack_size(STACK).spawn(move || {
            service.connection(&stream);
            still_open.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            // The connection was dropped with the closure.
            open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Starts `n` workers in threads of this process, on ports of 127.0.0.1:
/// their addresses.
pub fn spawn_local(n: usize) -> Result<Vec<String>, String> {
    let mut addresses = vec![];
    for _ in 0..n {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("a local worker: {e}"))?;
        addresses.push(listener.local_addr().map_err(|e| e.to_string())?.to_string());
        std::thread::Builder::new()
            .name("ryvex-local-worker".into())
            .spawn(move || serve(listener, Service::new(1, Arc::new(WorkerCache::none()), vec![], false, true)))
            .map_err(|e| format!("a local worker: {e}"))?;
    }
    Ok(addresses)
}

/// The variable that names the file of the key.
const KEY_VARIABLE: &str = "RYVEX_WORKER_KEY";

/// The key of `--key FILE`, else of the file `RYVEX_WORKER_KEY` names. A
/// file that cannot be read is an error, and so is an empty variable:
/// someone wanted a key, and does without in no case.
fn read_key(option: Option<PathBuf>) -> Result<Option<Key>, String> {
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
    fn new(key: Option<Key>, network: bool) -> Result<Trust, String> {
        if key.is_some() && network {
            return Err(format!(
                "--trusted-network is to do without a key, and there is one (--key or {KEY_VARIABLE}): one or \
                 the other"
            ));
        }
        Ok(Trust { key, network })
    }

    /// Whether the clear is out of the question with this address.
    fn needs_key(&self, ip: IpAddr) -> bool {
        self.key.is_none() && !self.network && !ip.to_canonical().is_loopback()
    }
}

/// `ryvex worker --listen ADDR [--key FILE] [--threads N] [--cache DIR]...`
/// and `ryvex worker --new-key FILE`.
pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    if args[0] == "--new-key" {
        let [_, file] = &args[..] else {
            return Err("ryvex worker --new-key FILE, alone: the file of the new key".into());
        };
        Key::random()?.write_new(file.as_ref())?;
        println!("{file}: a new key, for ryvex worker --key and ryvex ir build --workers ... --key");
        return Ok(ExitCode::SUCCESS);
    }
    let mut listen = None;
    let mut keys: Vec<PathBuf> = vec![];
    let (mut trusted_network, mut own_code_only) = (false, false);
    let mut threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let mut cache = worker_cache::Options::default();
    while !args.is_empty() {
        let a = args.remove(0);
        match a.as_str() {
            "--listen" if !args.is_empty() => listen = Some(args.remove(0)),
            "--key" if !args.is_empty() => keys.push(args.remove(0).into()),
            "--trusted-network" => trusted_network = true,
            "--own-code-only" => own_code_only = true,
            "--threads" if !args.is_empty() => {
                let t = args.remove(0);
                threads = t.parse().ok().filter(|&n| n > 0).ok_or(format!("--threads: {t} is not a count"))?;
            }
            "--cache" if !args.is_empty() => cache.dir = Some(args.remove(0).into()),
            "--cache-life" if !args.is_empty() => {
                cache.retention = Some(ryvex_cache::parse_retention(&args.remove(0))?);
            }
            "--cache-max" if !args.is_empty() => cache.max_bytes = Some(ryvex_cache::parse_size(&args.remove(0))?),
            "--cache-memory" if !args.is_empty() => cache.memory = Some(ryvex_cache::parse_size(&args.remove(0))?),
            _ => return Err(format!("unknown option {a} (ryvex worker --help)")),
        }
    }
    let listen = listen.ok_or("ryvex worker: --listen ADDR, such as 127.0.0.1:7070")?;
    let trust = Trust::new(read_key(keys.first().cloned())?, trusted_network)?;
    let mut known: Vec<(String, Key)> = vec![];
    for file in &keys {
        known.push((file.display().to_string(), Key::read(file)?));
    }
    if let (Some(key), true) = (&trust.key, known.is_empty()) {
        known.push((KEY_VARIABLE.to_string(), key.clone()));
    }
    let cannot = |e: io::Error| format!("cannot listen on {listen}: {e}");
    // Checked before anything listens.
    let addresses: Vec<SocketAddr> = listen.to_socket_addrs().map_err(cannot)?.collect();
    if let Some(open) = addresses.iter().find(|a| trust.needs_key(a.ip())) {
        return Err(format!(
            "ryvex worker: {} is an address other machines can reach, and there is no key: whoever reaches it \
             could read the code and put theirs in what you build. Make a key (ryvex worker --new-key FILE), copy \
             it to the machines that build, and give it to them and to the worker (--key FILE, or {KEY_VARIABLE}); \
             or --trusted-network to do without on a network where you trust everybody",
            open.ip()
        ));
    }
    let listener = TcpListener::bind(&addresses[..]).map_err(cannot)?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let kept = Arc::new(WorkerCache::open(&cache, ryvex_cache::Policy::from_env()?)?);
    // Computed now, so that the first request does not wait for it.
    let _ = executable_digest();
    eprintln!("     ryvex worker listening on {addr} ({threads} at once, ryvex {})", reuse::VERSION);
    let who = match (known.len(), trust.network) {
        (0, false) => "in clear, for this machine only (no key)",
        (0, true) => "in clear, for whoever reaches it (--trusted-network)",
        (1, _) => "encrypted, for the builds that have its key",
        (n, _) => &format!("encrypted, for the builds that have one of its {n} keys"),
    };
    eprintln!("     ryvex worker: {who}");
    eprintln!("     ryvex worker: {}", kept.describe());
    serve(listener, Service::new(threads, kept.clone(), known, own_code_only, false));
    kept.close();
    eprintln!("     ryvex worker stopped");
    Ok(ExitCode::from(130))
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

/// The variable that names the workers of `ryvex cc`, `ryvex c++` and
/// `ryvex swiftc`, whose commands are those of a `make`.
const WORKERS_VARIABLE: &str = "RYVEX_WORKERS";

/// The workers of the units of `ryvex cc`, `ryvex c++` and `ryvex swiftc`:
/// those of `--workers`, else of `RYVEX_WORKERS`, with the options of [`take_options`]. What goes wrong with
/// those of the variable is said with `explain` only: a script that tries
/// a compiler takes what it says for a warning.
pub fn take_unit_options(args: &mut Vec<String>, explain: bool) -> Result<Option<unit::Workers>, String> {
    let named = args.iter().any(|a| a == "--workers");
    if args.iter().any(|a| a == "--jobs") {
        return Err("--jobs is for ryvex ir build: make -jN compiles several files at once".into());
    }
    if !named && let Some(list) = std::env::var(WORKERS_VARIABLE).ok().filter(|l| !l.is_empty()) {
        args.extend(["--workers".to_string(), list]);
    }
    Ok(take_options(args)?.map(|options| unit::Workers::new(options, explain, named)))
}

/// Connects to a worker, at the first of its addresses that answers.
fn connect(addr: &str, trust: &Trust, deadline: Instant) -> Result<TcpStream, String> {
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

/// Sends a request to a worker and reads its answer.
pub fn exchange(addr: &str, trust: &Trust, request: &[u8], timeout: Duration) -> Result<Vec<Compiled>, String> {
    match converse(addr, trust, Kind::Request, request, timeout)? {
        (Kind::Compiled, payload) => compiled_from_bytes(&payload),
        (other, _) => Err(format!("the worker answered with a frame of kind {other:?}")),
    }
}

/// Asks a worker what it holds.
fn ask(addr: &str, trust: &Trust, ask: &[u8], timeout: Duration) -> Result<Held, String> {
    match converse(addr, trust, Kind::Ask, ask, timeout.min(ASK_TIMEOUT))? {
        (Kind::Held, payload) => Held::from_bytes(&payload),
        (other, _) => Err(format!("the worker answered with a frame of kind {other:?}")),
    }
}

/// Gives code to a worker: how many functions it keeps of it.
fn give(addr: &str, trust: &Trust, give: &[u8], timeout: Duration) -> Result<usize, String> {
    match converse(addr, trust, Kind::Give, give, timeout.min(GIVE_TIMEOUT))? {
        (Kind::Kept, payload) => {
            Reader::new(&payload).uint().map(|n| n as usize).map_err(|_| "a damaged answer".into())
        }
        (other, _) => Err(format!("the worker answered with a frame of kind {other:?}")),
    }
}

/// Splits the functions at `items` (index, weight) into `bins` batches of
/// sums as close as can be: the heaviest first, each to the lightest batch.
pub fn partition(items: &[(usize, usize)], bins: usize) -> Vec<Vec<usize>> {
    let mut sorted = items.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut out: Vec<(usize, Vec<usize>)> = vec![(0, vec![]); bins.max(1)];
    for (i, w) in sorted {
        let lightest = (0..out.len()).min_by_key(|&k| (out[k].0, k)).unwrap_or(0);
        out[lightest].0 += w.max(1);
        out[lightest].1.push(i);
    }
    out.into_iter()
        .map(|(_, mut v)| {
            v.sort_unstable();
            v
        })
        .collect()
}

/// What one worker did for a build.
#[derive(Clone, Debug)]
pub struct WorkerReport {
    pub address: String,
    /// Functions it held already, taken by the build.
    pub held: usize,
    pub sent: usize,
    pub received: usize,
    /// Functions the build gave it at the end, which it keeps.
    pub given: usize,
    pub seconds: f64,
    pub error: Option<String>,
}

impl WorkerReport {
    fn of(address: &str) -> WorkerReport {
        let address = address.to_string();
        WorkerReport { address, held: 0, sent: 0, received: 0, given: 0, seconds: 0.0, error: None }
    }
}

/// What came of a batch sent to a worker.
struct Exchanged {
    sent: usize,
    result: Result<Vec<Compiled>, String>,
    seconds: f64,
}

/// What the workers did for a build.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub workers: Vec<WorkerReport>,
    /// Functions whose code an earlier build kept: not sent.
    pub cached: usize,
    /// Functions taken from the workers, and used by the backend.
    pub used: usize,
    /// Functions the backend compiled here.
    pub here: usize,
    pub seconds: f64,
}

/// The side of the build: asks what the workers hold, sends batches,
/// gathers the code, gives what was compiled here.
pub struct Client {
    options: Options,
    target: String,
    level: u8,
    /// The workers in threads of this process, once they are started.
    started: RefCell<Option<Vec<String>>>,
    /// The workers that keep what builds give.
    takers: RefCell<Vec<String>>,
    /// What this build compiled itself, for them.
    gifts: RefCell<Vec<Compiled>>,
    pub report: RefCell<Report>,
}

impl Client {
    pub fn new(options: Options, target: Target, level: ryvex_opt::Level) -> Client {
        Client {
            options,
            target: target.name(),
            level: level as u8,
            started: RefCell::new(None),
            takers: Default::default(),
            gifts: Default::default(),
            report: Default::default(),
        }
    }

    /// The addresses of the workers of this process, started now if they
    /// are not.
    fn local_workers(&self) -> Result<Vec<String>, String> {
        let mut started = self.started.borrow_mut();
        if started.is_none() {
            *started = Some(spawn_local(self.options.jobs)?);
        }
        Ok(started.clone().unwrap_or_default())
    }

    fn origin(&self) -> Origin {
        let fingerprint = fingerprint(&self.target, self.level);
        Origin { fingerprint, target: self.target.clone(), level: self.level }
    }

    /// Asks every worker for the functions `wanted` (name, key): what each
    /// holds, or why it does not say.
    fn ask_all(&self, wanted: &[(String, String)]) -> Vec<(WorkerReport, Vec<Compiled>)> {
        let question = Ask { origin: self.origin(), wanted: wanted.to_vec() }.to_bytes();
        let (question, trust, timeout) = (&question, &self.options.trust, self.options.timeout);
        let answers = std::thread::scope(|scope| {
            let handles: Vec<_> = self
                .options
                .workers
                .iter()
                .map(|address| {
                    scope.spawn(move || {
                        let t = Instant::now();
                        let answer = ask(address, trust, question, timeout);
                        (answer, t.elapsed().as_secs_f64())
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().ok()).collect::<Vec<_>>()
        });
        let mut out = vec![];
        for (address, answer) in self.options.workers.iter().zip(answers) {
            let mut report = WorkerReport::of(address);
            let (answer, seconds) = answer.unwrap_or((Err("the thread of a worker failed".into()), 0.0));
            report.seconds = seconds;
            let code = match answer {
                Ok(held) => {
                    if held.takes {
                        self.takers.borrow_mut().push(address.clone());
                    }
                    held.code
                }
                Err(e) => {
                    report.error = Some(e);
                    vec![]
                }
            };
            out.push((report, code));
        }
        out
    }

    /// Notes the code of a function this build compiled itself.
    pub fn compiled_here(&self, name: &str, key: &str, code: &[u8]) {
        if !self.takers.borrow().is_empty() {
            self.gifts.borrow_mut().push(Compiled { name: name.into(), key: key.into(), code: code.into() });
        }
    }

    /// Gives the workers what this build compiled itself, each function to
    /// one of them: the end of the build.
    pub fn give_back(&self) {
        let (takers, gifts) = (self.takers.take(), self.gifts.take());
        if takers.is_empty() || gifts.is_empty() {
            return;
        }
        let items: Vec<(usize, usize)> = gifts.iter().enumerate().map(|(i, c)| (i, c.code.len())).collect();
        let origin = self.origin();
        let (gifts, origin, trust, timeout) = (&gifts, &origin, &self.options.trust, self.options.timeout);
        let given: Vec<Result<usize, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = takers
                .iter()
                .zip(partition(&items, takers.len()))
                .map(|(address, chosen)| {
                    scope.spawn(move || {
                        let mut room = MAX_GIFT;
                        let mut code = vec![];
                        for c in chosen.into_iter().map(|i| &gifts[i]) {
                            if c.code.len() <= room {
                                room -= c.code.len();
                                code.push(c.clone());
                            }
                        }
                        if code.is_empty() {
                            return Ok(0);
                        }
                        give(address, trust, &Give { origin: origin.clone(), code }.to_bytes(), timeout)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap_or(Err("the thread of a worker failed".into()))).collect()
        });
        let mut report = self.report.borrow_mut();
        for (address, given) in takers.iter().zip(given) {
            let Some(worker) = report.workers.iter_mut().rev().find(|w| w.address == *address) else { continue };
            match given {
                Ok(n) => worker.given += n,
                Err(e) => worker.error = Some(format!("it does not take what was compiled here: {e}")),
            }
        }
    }

    /// Compiles the functions of `module` at `wanted` (index, key) on the
    /// workers: the code of those that came back, by key, checked.
    pub fn dispatch(&self, module: &Module, backend: &str, wanted: &[(usize, String)]) -> HashMap<String, Vec<u8>> {
        let mut found: HashMap<String, Vec<u8>> = HashMap::new();
        if wanted.is_empty() {
            return found;
        }
        let started = Instant::now();
        // What is taken: code under a key this build computed, for that
        // function, and only if it is code.
        let mut expected: HashMap<&str, HashSet<&str>> = HashMap::new();
        for (i, key) in wanted {
            expected.entry(module.functions[*i].name.as_str()).or_default().insert(key);
        }
        let fits = |c: &Compiled| {
            expected.get(c.name.as_str()).is_some_and(|keys| keys.contains(c.key.as_str()))
                && is_code_of(&c.name, &c.code)
        };
        let names: Vec<(String, String)> =
            wanted.iter().map(|(i, key)| (module.functions[*i].name.clone(), key.clone())).collect();
        // The report of each worker; those that did not answer get no work.
        let mut reports: Vec<WorkerReport> = vec![];
        for (mut worker, code) in self.ask_all(&names) {
            let answered = code.len();
            let mut wrong = 0;
            for c in code {
                if !fits(&c) {
                    wrong += 1;
                } else if let Entry::Vacant(free) = found.entry(c.key) {
                    free.insert(c.code);
                    worker.held += 1;
                }
            }
            if wrong > 0 {
                worker.error = Some(format!("{wrong} of {answered} answers did not fit what was asked"));
            }
            reports.push(worker);
        }
        let left: Vec<&(usize, String)> = wanted.iter().filter(|(_, key)| !found.contains_key(key)).collect();
        let locals = if left.is_empty() { Ok(vec![]) } else { self.local_workers() };
        let first_local = reports.len();
        match locals {
            Ok(locals) => reports.extend(locals.iter().map(|a| WorkerReport::of(a))),
            Err(e) => eprintln!("     ryvex distributed: {e}"),
        }
        let live: Vec<usize> = (0..reports.len()).filter(|&w| reports[w].error.is_none()).collect();
        let items: Vec<(usize, usize)> = left.iter().map(|(i, _)| (*i, module.functions[*i].size())).collect();
        let batches = partition(&items, live.len());
        let origin = self.origin();
        let fingerprint = origin.fingerprint;
        let timeout = self.options.timeout;
        let (target, level) = (&self.target, self.level);
        // The threads that send the requests do not compile: the
        // extensions of this one go with each.
        let settings = &Settings::current();
        // The threads of this process are spoken to in clear.
        let clear = Trust::default();
        let results: Vec<(usize, Option<Exchanged>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = live
                .iter()
                .zip(&batches)
                .filter(|(_, batch)| !batch.is_empty())
                .map(|(&w, batch)| {
                    let fingerprint = &fingerprint;
                    let address = reports[w].address.clone();
                    let trust = if w < first_local { &self.options.trust } else { &clear };
                    let handle = scope.spawn(move || {
                        let t = Instant::now();
                        let request = Request {
                            fingerprint: fingerprint.clone(),
                            target: target.clone(),
                            level,
                            settings: settings.clone(),
                            backend: backend.to_string(),
                            module: binary::module(&prune(module, batch)),
                            names: batch.iter().map(|&i| module.functions[i].name.clone()).collect(),
                        };
                        let result = exchange(&address, trust, &request.to_bytes(), timeout);
                        Exchanged { sent: batch.len(), result, seconds: t.elapsed().as_secs_f64() }
                    });
                    (w, handle)
                })
                .collect();
            handles.into_iter().map(|(w, h)| (w, h.join().ok())).collect()
        });
        for (w, exchanged) in results {
            let worker = &mut reports[w];
            let Some(Exchanged { sent, result, seconds }) = exchanged else {
                worker.error = Some("the thread of a worker failed".into());
                continue;
            };
            worker.sent = sent;
            worker.seconds += seconds;
            match result {
                Ok(code) => {
                    let answered = code.len();
                    for c in code.into_iter().filter(|c| fits(c)) {
                        worker.received += 1;
                        if w >= first_local {
                            self.compiled_here(&c.name, &c.key, &c.code);
                        }
                        found.insert(c.key, c.code);
                    }
                    if worker.received < answered {
                        let wrong = answered - worker.received;
                        worker.error = Some(format!("{wrong} answers did not fit what was asked"));
                    }
                }
                Err(e) => worker.error = Some(e),
            }
        }
        // Nothing is given to a worker that failed.
        self.takers.borrow_mut().retain(|a| !reports.iter().any(|w| w.address == *a && w.error.is_some()));
        // The threads that had nothing to do are not worth a line.
        reports.retain(|w| w.sent > 0 || self.options.workers.contains(&w.address));
        let mut report = self.report.borrow_mut();
        report.workers.extend(reports);
        report.seconds += started.elapsed().as_secs_f64();
        found
    }

    /// Prints what the workers did.
    pub fn print_report(&self) {
        let r = self.report.borrow();
        if r.workers.is_empty() {
            eprintln!("     ryvex distributed: nothing to send, {} from the cache, {} compiled here", r.cached, r.here);
            return;
        }
        let sent: usize = r.workers.iter().map(|w| w.sent).sum();
        let held: usize = r.workers.iter().map(|w| w.held).sum();
        eprintln!(
            "     ryvex distributed: {sent} functions sent to {} workers in {:.2}s, {held} they held, {} used, {} \
             from the cache, {} compiled here",
            r.workers.len(),
            r.seconds,
            r.used,
            r.cached,
            r.here
        );
        for w in &r.workers {
            let mut line = format!("{}: {} of {} in {:.2}s", w.address, w.received, w.sent, w.seconds);
            if w.held > 0 {
                line += &format!(", {} it held", w.held);
            }
            if w.given > 0 {
                line += &format!(", {} given to it", w.given);
            }
            if let Some(e) = &w.error {
                line += if w.received < w.sent { "; the rest compiled here: " } else { "; " };
                line += e;
            }
            eprintln!("       {line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    const PROGRAM: &str = r#"
data mut @table align 8 = "\x05\x00\x00\x00\x00\x00\x00\x00" { 0: @leaf }
fn @leaf(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 3
  v2:i64 = mul v0, v1
  ret v2
}
fn @middle(i64) -> i64 noinline {
b0:
  v0:i64 = param 0
  v1:i64 = call @leaf(v0)
  v2:ptr = addr @table
  v3:i64 = load v2
  v4:i64 = add v1, v3
  ret v4
}
export fn @main() -> i64 {
b0:
  v0:i64 = iconst 7
  v1:i64 = call @middle(v0)
  v2:i64 = call @puts(v1)
  ret v1
}
"#;

    fn module() -> Module {
        ryvex_ir::parse::module(PROGRAM).unwrap()
    }

    fn x64() -> Target {
        Target::parse("x86_64-linux").unwrap()
    }

    /// The code of every function, compiled here, by key.
    fn local(m: &Module, target: Target) -> HashMap<String, Vec<u8>> {
        struct All(RefCell<HashMap<String, Vec<u8>>>);
        impl Cache for All {
            fn get(&self, _: Stage, _: &str, _: &str) -> Option<Vec<u8>> {
                None
            }
            fn put(&self, _: Stage, _: &str, key: &str, value: &[u8]) {
                self.0.borrow_mut().insert(key.into(), value.into());
            }
        }
        let all = Rc::new(All(RefCell::new(HashMap::new())));
        reuse::with(all.clone(), || crate::targets::compile_for(m, target, true)).unwrap();
        all.0.take()
    }

    fn request(m: &Module, target: Target, chosen: &[usize], backend: &str) -> Request {
        Request {
            fingerprint: fingerprint(&target.name(), 2),
            target: target.name(),
            level: 2,
            settings: Settings::current(),
            backend: backend.into(),
            module: binary::module(&prune(m, chosen)),
            names: chosen.iter().map(|&i| m.functions[i].name.clone()).collect(),
        }
    }

    #[test]
    fn frames_come_back() {
        let mut bytes = vec![];
        write_frame(&mut bytes, Kind::Request, b"hello").unwrap();
        assert_eq!(bytes.len(), HEADER + 5);
        assert_eq!(read_frame(&mut &bytes[..], MAX_FRAME).unwrap(), (Kind::Request, b"hello".to_vec()));
    }

    #[test]
    fn damaged_frames_are_errors() {
        let mut good = vec![];
        write_frame(&mut good, Kind::Compiled, &[7; 40]).unwrap();
        // Cut anywhere.
        for cut in 0..good.len() {
            assert!(read_frame(&mut &good[..cut], MAX_FRAME).is_err(), "cut at {cut}");
        }
        // Another magic, another version, an unknown kind, a flag.
        for (at, value) in [(0, b'X'), (8, PROTOCOL as u8 + 1), (9, 1), (10, 0), (10, 77), (11, 1)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(read_frame(&mut &bad[..], MAX_FRAME).is_err(), "byte {at} = {value}");
        }
        // A length over the limit allocates nothing.
        let mut huge = good.clone();
        huge[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        let e = read_frame(&mut &huge[..], MAX_FRAME).unwrap_err();
        assert!(e.contains("over the limit"), "{e}");
        assert!(read_frame(&mut &good[..], 10).is_err());
        // Noise.
        let mut rng = ryvex_fuzz::Rng::new(5);
        for _ in 0..2000 {
            let n = (rng.bits() % 64) as usize;
            let noise: Vec<u8> = (0..n).map(|_| rng.bits() as u8).collect();
            let _ = read_frame(&mut &noise[..], MAX_FRAME);
        }
    }

    #[test]
    fn a_worker_returns_the_code_of_a_local_build() {
        let m = module();
        let target = x64();
        let here = local(&m, target);
        for chosen in [vec![0], vec![1], vec![2], vec![0, 2], vec![0, 1, 2]] {
            let req = request(&m, target, &chosen, "x86_64-linux");
            let back = Request::from_bytes(&req.to_bytes()).unwrap();
            assert_eq!(back, req);
            let compiled = compile_request(&back).unwrap();
            assert_eq!(compiled.len(), chosen.len());
            for c in compiled {
                assert_eq!(here.get(&c.key), Some(&c.code), "@{}: not the code of a local build", c.name);
            }
        }
    }

    /// Every setting goes with a request: the worker makes the code of a
    /// build with it, whose keys are not those of a build without.
    #[test]
    fn the_settings_go_with_a_request() {
        use ryvex_codegen::*;
        use std::any::Any;
        let m = ryvex_ir::parse::module(
            r#"data mut @far align 8 = "\x05\x00\x00\x00"
fn @f(i32, i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = param 1
  v2:i32 = mul v0, v1
  v3:i32 = call @other(v2)
  v4:ptr = addr @far
  v5:i32 = load v4
  v6:i32 = add v3, v5
  v7:i32 = add v6, v0
  switch v7, [0: b1, 1: b2, 2: b3, 3: b1, 4: b2, 5: b3, 6: b1, 7: b2], b3
b1:
  v8:i32 = call @other(v0)
  ret v8
b2:
  ret v1
b3:
  ret v7
}
"#,
        )
        .unwrap();
        type Setting = fn() -> Box<dyn Any>;
        let settings: [(&str, &str, Setting); 14] = [
            ("x86_64-linux", "extensions", || Box::new(cpu::scoped(cpu::Features::BASELINE.with(cpu::Features::AVX2)))),
            ("x86_64-linux", "registers made 0", || {
                Box::new(zero_regs::scoped(zero_regs::Which::named("used-gpr").unwrap()))
            }),
            ("x86_64-linux", "frame pointer", || Box::new(frame_pointer::scoped(true))),
            ("x86_64-linux", "red zone", || Box::new(red_zone::scoped(false))),
            ("x86_64-linux", "probes", || Box::new(stack_probes::scoped(true))),
            ("x86_64-linux", "tables", || Box::new(switches::scoped(false))),
            ("x86_64-linux", "stack", || Box::new(overalign::scoped(8))),
            ("x86_64-linux", "protection", || {
                Box::new(branch_protection::scoped(branch_protection::Protection::from_byte(1).unwrap()))
            }),
            ("x86_64-linux", "thunks", || Box::new(speculation::scoped(speculation::Barriers::from_byte(1).unwrap()))),
            ("x86_64-linux", "layout", || Box::new(layout::scoped(layout::Layout::PLAIN))),
            ("x86_64-linux", "position", || {
                let hidden = ["other".to_string()];
                Box::new(crate::cc::Positioned::new(pic::Position::new(pic::Model::Pic, hidden)))
            }),
            ("i686-linux", "realignment", || Box::new(realign::scoped(true))),
            ("armv7-linux", "Thumb-2", || Box::new(thumb::scoped(true))),
            ("armv7-linux", "version of ARM", || {
                Box::new(arm::scoped(arm::Profile::parse_name("armv6+vfp-hf").unwrap()))
            }),
        ];
        for (name, what, set) in settings {
            let target = Target::parse(name).unwrap();
            let at = m.functions.iter().position(|f| f.name == "f").unwrap();
            let plain = (local(&m, target), request(&m, target, &[at], name));
            let with = {
                let _set = set();
                (local(&m, target), request(&m, target, &[at], name))
            };
            assert!(with.0.keys().all(|k| !plain.0.contains_key(k)), "{what}: the same keys");
            for (code, req) in [plain, with] {
                let back = Request::from_bytes(&req.to_bytes()).unwrap();
                assert_eq!(back, req, "{what}");
                let compiled = compile_request(&back).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(code.get(&compiled[0].key), Some(&compiled[0].code), "{what}");
                assert_eq!(Settings::current(), request(&m, target, &[at], name).settings, "{what}: left behind");
            }
        }
        // A setting of another RYVEX, or none.
        let mut req = request(&m, x64(), &[0], "x86_64-linux");
        let bytes = req.settings.bytes().to_vec();
        let unknown = String::from_utf8_lossy(&bytes).replacen("baseline", "avx512zz", 1);
        if unknown.len() == bytes.len() {
            req.settings = Settings::of_bytes(unknown.into_bytes());
            assert!(compile_request(&req).unwrap_err().contains("avx512zz"));
        }
        for cut in 0..bytes.len() {
            req.settings = Settings::of_bytes(bytes[..cut].to_vec());
            assert!(compile_request(&req).is_err(), "{cut}");
        }
    }

    #[test]
    fn requests_of_another_build_are_refused() {
        let m = module();
        let target = x64();
        let mut req = request(&m, target, &[1], "x86_64-linux");
        req.fingerprint = fingerprint(&target.name(), 0);
        let e = compile_request(&req).unwrap_err();
        assert!(e.contains("fingerprint"), "{e}");
        let mut other = request(&m, target, &[1], "x86_64-linux");
        other.level = 1;
        assert!(compile_request(&other).unwrap_err().contains("fingerprint"));
        let wrong_backend = request(&m, target, &[1], "aarch64-linux");
        assert!(compile_request(&wrong_backend).unwrap_err().contains("backend"));
        let mut missing = request(&m, target, &[1], "x86_64-linux");
        missing.names.push("nowhere".into());
        assert!(compile_request(&missing).is_err());
        let mut wasm = request(&m, target, &[1], "x86_64-linux");
        wasm.target = "wasm32".into();
        assert!(compile_request(&wasm).is_err());
    }

    #[test]
    fn damaged_requests_are_refused_not_panics() {
        let m = module();
        let bytes = request(&m, x64(), &[0, 1, 2], "x86_64-linux").to_bytes();
        let (kind, _) = answer(Kind::Request, &bytes);
        assert_eq!(kind, Kind::Compiled);
        for cut in 0..bytes.len() {
            assert_eq!(answer(Kind::Request, &bytes[..cut]).0, Kind::Refused);
        }
        assert_eq!(answer(Kind::Compiled, &bytes).0, Kind::Refused);
        // Bytes changed at random: refused, or compiled when the change is
        // harmless, never a panic.
        let mut rng = ryvex_fuzz::Rng::new(11);
        for _ in 0..300 {
            let mut bad = bytes.clone();
            for _ in 0..1 + rng.bits() % 4 {
                let at = (rng.bits() as usize) % bad.len();
                bad[at] = rng.bits() as u8;
            }
            let _ = answer(Kind::Request, &bad);
        }
        // The module alone changed, under the right fingerprint: what the
        // worker reads past the checks of the frame.
        let good = request(&m, x64(), &[0, 1, 2], "x86_64-linux");
        let (mut decoded, mut refused) = (0, 0);
        for _ in 0..1000 {
            let mut bad = good.clone();
            for _ in 0..1 + rng.bits() % 3 {
                let at = (rng.bits() as usize) % bad.module.len();
                bad.module[at] = rng.bits() as u8;
            }
            decoded += binary::read_module(&bad.module).is_ok() as usize;
            refused += (answer(Kind::Request, &bad.to_bytes()).0 == Kind::Refused) as usize;
        }
        assert!(decoded > 50 && refused > 50, "{decoded} decoded, {refused} refused");
        assert!(compiled_from_bytes(&[5, 1, 2]).is_err());
    }

    #[test]
    fn batches_are_balanced() {
        let items: Vec<(usize, usize)> = (0..10).map(|i| (i, [50, 1, 1, 30, 20, 2, 2, 9, 9, 9][i])).collect();
        let bins = partition(&items, 3);
        assert_eq!(bins.len(), 3);
        let mut all: Vec<usize> = bins.iter().flatten().copied().collect();
        all.sort_unstable();
        assert_eq!(all, (0..10).collect::<Vec<_>>());
        let sums: Vec<usize> = bins.iter().map(|b| b.iter().map(|&i| items[i].1).sum()).collect();
        assert_eq!(sums.iter().max(), Some(&50));
        assert_eq!(partition(&items, 1)[0].len(), 10);
        assert!(partition(&[], 2).iter().all(Vec::is_empty));
    }

    #[test]
    fn workers_on_this_machine_answer_and_refuse() {
        let m = module();
        let target = x64();
        let here = local(&m, target);
        let (address, clear) = (spawn_local(1).unwrap().remove(0), Trust::default());
        let req = request(&m, target, &[0, 1, 2], "x86_64-linux");
        let compiled = exchange(&address, &clear, &req.to_bytes(), MINUTE).unwrap();
        assert_eq!(compiled.len(), 3);
        assert!(compiled.iter().all(|c| here.get(&c.key) == Some(&c.code)));
        let mut other = req.clone();
        other.fingerprint = "0".repeat(64);
        assert!(exchange(&address, &clear, &other.to_bytes(), MINUTE).unwrap_err().contains("fingerprint"));
        // Garbage instead of a frame: refused, and the worker serves on.
        let mut s = TcpStream::connect(&address).unwrap();
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        let (kind, _) = read_frame(&mut s, MAX_FRAME).unwrap();
        assert_eq!(kind, Kind::Refused);
        assert_eq!(exchange(&address, &clear, &req.to_bytes(), MINUTE).unwrap().len(), 3);
    }

    #[test]
    fn a_silent_worker_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let keep = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(1500));
            drop(s);
        });
        let started = Instant::now();
        let e = exchange(&address, &Trust::default(), b"x", Duration::from_millis(300)).unwrap_err();
        assert!(started.elapsed() < Duration::from_millis(1400), "{e}");
        keep.join().unwrap();
    }

    /// A worker on this machine that keeps what it compiles in memory: its
    /// address and what it keeps.
    fn worker(key: Option<&Key>, own_code_only: bool) -> (String, Arc<WorkerCache>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let kept = Arc::new(WorkerCache::open(&Default::default(), Default::default()).unwrap());
        let keys = key.map(|k| ("key".to_string(), k.clone())).into_iter().collect();
        let service = Service::new(2, kept.clone(), keys, own_code_only, true);
        std::thread::spawn(move || serve(listener, service));
        (address, kept)
    }

    fn with_key(key: &Key) -> Trust {
        Trust { key: Some(key.clone()), network: false }
    }

    /// What someone on the network does to one direction of a connection.
    #[derive(Clone, Copy, Debug, Default)]
    struct Harm {
        /// Changes the byte at this place.
        flip: Option<usize>,
        /// Lets nothing through from this place on.
        cut: Option<usize>,
    }

    /// What crossed each direction: from the build, from the worker.
    type Seen = Arc<Mutex<[Vec<u8>; 2]>>;

    /// Someone on the network, between a build and the worker at `real`:
    /// the address that reaches them, and what they see.
    fn between(real: &str, harm: [Harm; 2]) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let seen: Seen = Default::default();
        let (real, saw) = (real.to_string(), seen.clone());
        std::thread::spawn(move || {
            let (build, _) = listener.accept().unwrap();
            let worker = TcpStream::connect(real).unwrap();
            std::thread::scope(|s| {
                let ways = [(&build, &worker, 0), (&worker, &build, 1)];
                for (mut from, mut to, way) in ways {
                    let (harm, saw) = (harm[way], saw.clone());
                    s.spawn(move || {
                        let (mut buf, mut at) = ([0u8; 4096], 0);
                        while let Ok(n @ 1..) = from.read(&mut buf) {
                            saw.lock().unwrap()[way].extend_from_slice(&buf[..n]);
                            if let Some(f) = harm.flip.filter(|f| (at..at + n).contains(f)) {
                                buf[f - at] ^= 4;
                            }
                            let through = harm.cut.map_or(n, |c| n.min(c.saturating_sub(at)));
                            if to.write_all(&buf[..through]).is_err() || through < n {
                                break;
                            }
                            at += n;
                        }
                        let _ = to.shutdown(std::net::Shutdown::Both);
                        let _ = from.shutdown(std::net::Shutdown::Both);
                    });
                }
            });
        });
        (address, seen)
    }

    #[test]
    fn a_key_opens_a_worker_and_nothing_falls_back_to_the_clear() {
        let m = module();
        let here = local(&m, x64());
        let req = request(&m, x64(), &[0, 1, 2], "x86_64-linux").to_bytes();
        let (key, other) = (Key::random().unwrap(), Key::random().unwrap());
        let (secure, _) = worker(Some(&key), false);
        let (clear, _) = worker(None, false);
        let compiled = exchange(&secure, &with_key(&key), &req, MINUTE).unwrap();
        assert!(compiled.len() == 3 && compiled.iter().all(|c| here.get(&c.key) == Some(&c.code)));
        // Another key, no key, a key for a worker that has none.
        let e = exchange(&secure, &with_key(&other), &req, MINUTE).unwrap_err();
        assert!(e.contains("its key is not the one here"), "{e}");
        let e = exchange(&secure, &Trust::default(), &req, MINUTE).unwrap_err();
        assert!(e.contains("this worker has a key"), "{e}");
        let e = exchange(&clear, &with_key(&key), &req, MINUTE).unwrap_err();
        assert!(e.contains("this worker has no key"), "{e}");
        // A long request in clear: all of it is read, so that the build
        // reads why it is refused.
        let long = vec![7; 20 << 20];
        let e = exchange(&secure, &Trust::default(), &long, MINUTE).unwrap_err();
        assert!(e.contains("this worker has a key"), "{e}");
        // The worker serves on.
        assert_eq!(exchange(&secure, &with_key(&key), &req, MINUTE).unwrap().len(), 3);
    }

    /// A worker without the key, whatever it says in clear: a build with a
    /// key uses nothing of it, and sends it nothing but its first message.
    #[test]
    fn a_build_with_a_key_believes_nothing_in_clear() {
        let m = module();
        let req = request(&m, x64(), &[1], "x86_64-linux");
        let code = compiled_to_bytes(&compile_request(&req).unwrap());
        let mut welcome = vec![0x5a; channel::HANDSHAKE];
        welcome[31] = 1;
        for (kind, payload, why) in [
            (Kind::Compiled, code.clone(), "over the limit"),
            (Kind::Compiled, vec![0], "in clear"),
            (Kind::Held, vec![0, 0], "in clear"),
            (Kind::Refused, refusal("come in clear\u{1b}[2J"), "come in clear?[2J (said in clear)"),
            (Kind::Welcome, welcome, "its key is not the one here"),
            (Kind::Welcome, vec![], "cut short"),
        ] {
            let payload = if why == "over the limit" { [payload, vec![0; MAX_WORD]].concat() } else { payload };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let fake = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut first = [0; HEADER + channel::HANDSHAKE];
                s.read_exact(&mut first).unwrap();
                write_frame(&mut s, kind, &payload).unwrap();
                let mut rest = vec![];
                let _ = s.read_to_end(&mut rest);
                (first, rest)
            });
            let e = exchange(&address, &with_key(&Key::random().unwrap()), &req.to_bytes(), MINUTE).unwrap_err();
            assert!(e.contains(why), "{kind:?}: {e}");
            let (first, rest) = fake.join().unwrap();
            assert_eq!(first[10], Kind::Hello as u8);
            assert!(rest.is_empty(), "{kind:?}: {} bytes more", rest.len());
        }
    }

    #[test]
    fn someone_on_the_network_reads_and_changes_nothing() {
        let m = module();
        let req = request(&m, x64(), &[0, 1, 2], "x86_64-linux").to_bytes();
        let key = Key::random().unwrap();
        let trust = with_key(&key);
        let (real, _) = worker(Some(&key), false);
        let holds = |bytes: &[u8], word: &[u8]| bytes.windows(word.len()).any(|w| w == word);
        // In clear the names are there; with the key nothing is.
        let (clear, _) = worker(None, false);
        for (real, trust, visible) in [(&clear, &Trust::default(), true), (&real, &trust, false)] {
            let (address, seen) = between(real, Default::default());
            assert_eq!(exchange(&address, trust, &req, MINUTE).unwrap().len(), 3);
            for way in 0..2 {
                assert_eq!(holds(&seen.lock().unwrap()[way], b"middle"), visible, "way {way}");
            }
        }
        let (address, seen) = between(&real, Default::default());
        exchange(&address, &trust, &req, MINUTE).unwrap();
        let [from_build, from_worker] = seen.lock().unwrap().clone();
        // A bit changed or the end cut off, in each direction: never code.
        for (way, len) in [from_build.len(), from_worker.len()].into_iter().enumerate() {
            let places = (0..90).chain((90..len).step_by(len / 23)).chain([len - 1]);
            for at in places {
                for harm in [Harm { flip: Some(at), cut: None }, Harm { flip: None, cut: Some(at) }] {
                    let mut both = [Harm::default(); 2];
                    both[way] = harm;
                    let (address, _) = between(&real, both);
                    // The length of the first message grown: it is waited for.
                    let r = exchange(&address, &trust, &req, Duration::from_millis(700));
                    assert!(r.is_err(), "way {way}, {harm:?}");
                }
            }
        }
        // All that the build said, sent again: the worker answers the
        // handshake, then finds the records wrong and says no more.
        let mut again = TcpStream::connect(&real).unwrap();
        again.write_all(&from_build).unwrap();
        let mut answer = vec![];
        let _ = again.read_to_end(&mut answer);
        assert_eq!(answer.len(), HEADER + channel::HANDSHAKE);
        assert_ne!(answer[HEADER..], from_worker[HEADER..][..channel::HANDSHAKE]);
        // And all that the worker said, sent again to a build.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(&from_worker);
            let _ = io::copy(&mut s, &mut io::sink());
        });
        let e = exchange(&address, &trust, &req, MINUTE).unwrap_err();
        assert!(e.contains("its key is not the one here"), "{e}");
        assert_eq!(exchange(&real, &trust, &req, MINUTE).unwrap().len(), 3);
    }

    fn origin() -> Origin {
        Origin { fingerprint: fingerprint("x86_64-linux", 2), target: "x86_64-linux".into(), level: 2 }
    }

    #[test]
    fn workers_share_what_builds_compile() {
        let m = module();
        let all = compile_request(&request(&m, x64(), &[0, 1, 2], "x86_64-linux")).unwrap();
        let question = |all: &[Compiled]| {
            let wanted = all.iter().map(|c| (c.name.clone(), c.key.clone())).collect();
            Ask { origin: origin(), wanted }.to_bytes()
        };
        let gift = |code: &[Compiled]| Give { origin: origin(), code: code.to_vec() }.to_bytes();
        let key = Key::random().unwrap();
        let trust = with_key(&key);
        let (address, kept) = worker(Some(&key), false);
        assert_eq!(ask(&address, &trust, &question(&all), MINUTE), Ok(Held { takes: true, code: vec![] }));
        assert_eq!(give(&address, &trust, &gift(&all[..2]), MINUTE), Ok(2));
        let held = ask(&address, &trust, &question(&all), MINUTE).unwrap();
        assert_eq!(held.code, all[..2]);
        // Asked twice for the same: answered once. Under the name of
        // another function: not held.
        let twice = [&all[..1], &all[..1]].concat();
        assert_eq!(ask(&address, &trust, &question(&twice), MINUTE).unwrap().code.len(), 1);
        let mut renamed = all[0].clone();
        renamed.name = "main".into();
        assert!(ask(&address, &trust, &question(&[renamed.clone()]), MINUTE).unwrap().code.is_empty());
        // What it holds is not replaced, and what is no code of the
        // function it names, or under no key, is not kept.
        let mut replaced = all[0].clone();
        replaced.code = all[0].code.clone();
        let last = replaced.code.len() - 1;
        replaced.code[last] ^= 1;
        let mut damaged = all[2].clone();
        damaged.code.truncate(3);
        let mut under_no_key = all[2].clone();
        under_no_key.key = "../../elsewhere".into();
        renamed.key = "0".repeat(64);
        assert_eq!(give(&address, &trust, &gift(&[replaced, damaged, under_no_key, renamed]), MINUTE), Ok(0));
        assert_eq!(ask(&address, &trust, &question(&all), MINUTE).unwrap().code, all[..2]);
        // Of another build: refused.
        let mut other = origin();
        other.fingerprint = "é".repeat(20);
        let bytes = Give { origin: other.clone(), code: all.clone() }.to_bytes();
        assert!(give(&address, &trust, &bytes, MINUTE).unwrap_err().contains("fingerprint"));
        let bytes = Ask { origin: other, wanted: vec![] }.to_bytes();
        assert!(ask(&address, &trust, &bytes, MINUTE).unwrap_err().contains("fingerprint"));
        // A request finds what was given.
        let req = request(&m, x64(), &[0, 1, 2], "x86_64-linux");
        assert_eq!(compile_request_with(&req, &kept).unwrap(), (all.clone(), vec![true, true, false]));
        // Without a key, or with --own-code-only, nothing given is kept.
        for (address, trust) in [(worker(None, false).0, Trust::default()), (worker(Some(&key), true).0, trust)] {
            assert!(!ask(&address, &trust, &question(&all), MINUTE).unwrap().takes);
            assert!(give(&address, &trust, &gift(&all), MINUTE).unwrap_err().contains("keeps nothing"));
            assert!(ask(&address, &trust, &question(&all), MINUTE).unwrap().code.is_empty());
        }
    }

    #[test]
    fn damaged_questions_and_gifts_are_refused_not_panics() {
        let m = module();
        let all = compile_request(&request(&m, x64(), &[0, 1, 2], "x86_64-linux")).unwrap();
        let wanted = all.iter().map(|c| (c.name.clone(), c.key.clone())).collect();
        let asked = Ask { origin: origin(), wanted };
        let given = Give { origin: origin(), code: all };
        assert_eq!(Ask::from_bytes(&asked.to_bytes()).unwrap(), asked);
        assert_eq!(Give::from_bytes(&given.to_bytes()).unwrap(), given);
        let held = Held { takes: true, code: given.code.clone() };
        assert_eq!(Held::from_bytes(&held.to_bytes()).unwrap(), held);
        let kept = Arc::new(WorkerCache::open(&Default::default(), Default::default()).unwrap());
        let mut rng = ryvex_fuzz::Rng::new(23);
        for (kind, bytes) in [(Kind::Ask, asked.to_bytes()), (Kind::Give, given.to_bytes())] {
            for cut in 0..bytes.len() {
                assert_eq!(
                    answer_with(kind, &bytes[..cut], &kept, true, true).kind,
                    Kind::Refused,
                    "{kind:?} at {cut}"
                );
            }
            for _ in 0..500 {
                let mut bad = bytes.clone();
                for _ in 0..1 + rng.bits() % 4 {
                    let at = (rng.bits() as usize) % bad.len();
                    bad[at] = rng.bits() as u8;
                }
                let _ = answer_with(kind, &bad, &kept, true, true);
                let _ = Held::from_bytes(&bad);
            }
        }
    }

    #[test]
    fn the_clear_stays_on_this_machine() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let clear = Trust::default();
        for here in ["127.0.0.1", "127.3.2.1", "::1", "::ffff:127.0.0.1"] {
            assert!(!clear.needs_key(ip(here)), "{here}");
        }
        let elsewhere = ["0.0.0.0", "::", "10.0.0.1", "192.0.2.7", "fe80::1", "::ffff:10.0.0.1", "::ffff:0.0.0.0"];
        for other in elsewhere {
            assert!(clear.needs_key(ip(other)), "{other}");
            assert!(!Trust { key: None, network: true }.needs_key(ip(other)));
            assert!(!with_key(&Key::random().unwrap()).needs_key(ip(other)));
        }
        // An address kept for documentation: refused before anything is
        // sent, so at once.
        let e = exchange("192.0.2.7:7070", &clear, b"x", MINUTE).unwrap_err();
        assert!(e.contains("another machine"), "{e}");
        assert!(Trust::new(Some(Key::random().unwrap()), true).unwrap_err().contains("one or the other"));
    }

    #[test]
    fn messages_are_fit_for_a_terminal() {
        assert_eq!(printable("a\u{1b}[31m\nb\u{9b}é"), "a?[31m?b?é");
        assert_eq!(printable(&"x".repeat(5000)).len(), 600);
        assert_eq!(short("ééééééééééééé"), "éééééééééééé");
        assert_eq!(short("abc"), "abc");
    }
}
