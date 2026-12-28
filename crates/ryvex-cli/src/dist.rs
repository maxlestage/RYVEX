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
//! The protocol, over TCP: frames, each a header of 16 bytes (`RYVXDIST`,
//! the version of the protocol on 2 bytes, the kind of the frame, a byte of
//! zero, the length of the payload on 4 bytes, little-endian) and the
//! payload, of 256 MiB at most. One request, one answer per connection.
//! Every read has a deadline. A frame that is not one (another magic,
//! another version, a length over the limit, a payload cut short or
//! damaged) is an error, never a panic, on both sides.

use crate::worker_cache::{self, WorkerCache};
use ryvex_codegen::Target;
use ryvex_ir::binary::{self, Reader, Writer};
use ryvex_ir::reuse::{self, Cache, Stage};
use ryvex_ir::{Function, Module, Term};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const HELP: &str = "\
ryvex worker: compile functions for the distributed builds of other machines

  ryvex worker --listen ADDR      wait for builds on ADDR (such as 0.0.0.0:7070, or
                                  127.0.0.1:0 for a free port, which it prints)
               [--threads N]      compile N batches at once (default: the cores)
               [--cache DIR]      keep what it compiled in DIR too (below)

A build sends the functions of a module to workers:

  ryvex ir build FILE --workers HOST:PORT,HOST:PORT [--jobs N] [--worker-timeout S]

--jobs N adds N workers in threads of the build itself (and reads, verifies
and optimizes the module in N threads). The module is
optimized where the build runs; the workers compile the machine code of its
functions (for wasm32, their bodies), in batches balanced by size, and the
build gathers it: the executable is the same, byte for byte, as a build
without workers. What no worker returns (refused, failed, too slow: 120 s by
default) is compiled where the build runs. Functions an earlier build kept in
the cache (RYVEX_CACHE) are not sent.

A worker keeps the code it compiled, under the key the build computes for
each function: a build that sends the same functions again is answered
without compiling them again.

  --cache-memory SIZE             what it keeps in memory (256M by default; 0: nothing)
  --cache DIR                     keep it in DIR too: an empty or new directory, or
                                  one a worker kept before; swept when the worker
                                  starts, once a minute and when it stops
  --cache-life POLICY             how long DIR keeps it, as RYVEX_CACHE: ephemeral
                                  (default: DIR is destroyed when the worker stops),
                                  a lifetime of 7d at most after the last use (ttl=2h),
                                  session, or off (nothing kept, in memory neither)
  --cache-max SIZE                the budget of DIR (RYVEX_CACHE_MAX, 2G by default)

What DIR gives is checked (a SHA-256 of each entry, and the code must be that
of the function asked for): a damaged entry is compiled again.

A worker compiles only for its own build of RYVEX: same version, same
executable, and the target and the level of the request. It trusts the
machines that reach it: listen on an address only they reach.
";

/// The magic of a frame.
pub const MAGIC: &[u8; 8] = b"RYVXDIST";
/// The version of the protocol.
pub const PROTOCOL: u16 = 18;
/// The largest payload of a frame.
pub const MAX_FRAME: usize = 256 << 20;
/// The size of the header of a frame.
const HEADER: usize = 16;
/// How long a worker waits for the whole of a request, and for the
/// client to take its answer.
const WORKER_TIMEOUT: Duration = Duration::from_secs(120);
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
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        match b {
            1 => Some(Kind::Request),
            2 => Some(Kind::Compiled),
            3 => Some(Kind::Refused),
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
    let len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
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
    Ok((kind, payload))
}

/// A batch of functions to compile.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub fingerprint: String,
    pub target: String,
    pub level: u8,
    /// The extensions of the processor of x86-64 the code may use
    /// ([`ryvex_codegen::cpu::Features::names`]): `baseline` by default.
    pub cpu: String,
    /// Whether the stack is realigned by every function
    /// ([`ryvex_codegen::realign`], `-mstackrealign` for i686).
    pub realign: bool,
    /// Whether the code of ARMv7 is Thumb-2 ([`ryvex_codegen::thumb`],
    /// `-mthumb`).
    pub thumb: bool,
    /// The version of 32-bit ARM and the convention of its floats
    /// ([`ryvex_codegen::arm::Profile::name`]): `armv7-a+vfp-hf` by default.
    pub arm: String,
    /// Whether rbp is the frame pointer of every function of x86-64
    /// ([`ryvex_codegen::frame_pointer`], `-fno-omit-frame-pointer`).
    pub frame_pointer: bool,
    /// Whether the code of x86-64 may use the bytes below rsp
    /// ([`ryvex_codegen::red_zone`], not with `-mno-red-zone`).
    pub red_zone: bool,
    /// Whether each page of a large frame is touched
    /// ([`ryvex_codegen::stack_probes`], `-fstack-clash-protection`).
    pub stack_probes: bool,
    /// The registers made 0 before a return
    /// ([`ryvex_codegen::zero_regs::Which::name`], `-fzero-call-used-regs=`),
    /// `skip` for none.
    pub zero_regs: String,
    /// The jumps and the returns that the processor checks
    /// ([`ryvex_codegen::branch_protection::Protection::byte`]).
    pub protection: u8,
    /// Tables of jumps ([`ryvex_codegen::switches::allowed`], not with
    /// `-fno-jump-tables`).
    pub jump_tables: bool,
    /// The alignment of the stack ([`ryvex_codegen::overalign::stack`]).
    pub stack_align: u8,
    /// The calls and the returns by thunks
    /// ([`ryvex_codegen::speculation::Barriers::byte`]).
    pub speculation: u8,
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
        w.str(&self.cpu);
        w.bool(self.realign);
        w.bool(self.thumb);
        w.str(&self.arm);
        w.bool(self.frame_pointer);
        w.bool(self.red_zone);
        w.bool(self.stack_probes);
        w.str(&self.zero_regs);
        w.u8(self.protection);
        w.bool(self.jump_tables);
        w.u8(self.stack_align);
        w.u8(self.speculation);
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
        let cpu = r.str().map_err(bad)?;
        let realign = r.bool().map_err(bad)?;
        let thumb = r.bool().map_err(bad)?;
        let arm = r.str().map_err(bad)?;
        let frame_pointer = r.bool().map_err(bad)?;
        let red_zone = r.bool().map_err(bad)?;
        let stack_probes = r.bool().map_err(bad)?;
        let zero_regs = r.str().map_err(bad)?;
        let protection = r.u8().map_err(bad)?;
        let jump_tables = r.bool().map_err(bad)?;
        let stack_align = r.u8().ok().filter(|n| matches!(n, 8 | 16)).ok_or("a damaged request")?;
        let speculation = r.u8().map_err(bad)?;
        let backend = r.str().map_err(bad)?;
        let module = r.raw().map_err(bad)?.to_vec();
        let n = r.count().map_err(bad)?;
        let names = (0..n).map(|_| r.str().map_err(bad)).collect::<Result<_, _>>()?;
        if !r.at_end() {
            return Err("a damaged request (bytes after its end)".into());
        }
        Ok(Request {
            fingerprint,
            target,
            level,
            cpu,
            realign,
            thumb,
            arm,
            frame_pointer,
            red_zone,
            stack_probes,
            zero_regs,
            protection,
            jump_tables,
            stack_align,
            speculation,
            backend,
            module,
            names,
        })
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

pub fn compiled_to_bytes(all: &[Compiled]) -> Vec<u8> {
    let mut w = Writer::new();
    w.uint(all.len() as u64);
    for c in all {
        w.str(&c.name);
        w.str(&c.key);
        w.raw(&c.code);
    }
    w.bytes
}

pub fn compiled_from_bytes(bytes: &[u8]) -> Result<Vec<Compiled>, String> {
    let r = &mut Reader::new(bytes);
    let bad = |_| "a damaged answer".to_string();
    let n = r.count().map_err(bad)?;
    let mut out = Vec::with_capacity(n);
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

/// The SHA-256 of the executable that runs, computed once.
fn executable_digest() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| {
        let digest = || -> io::Result<String> {
            let mut file = std::fs::File::open(std::env::current_exe()?)?;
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
        let bytes = self.kept.get(&worker_cache::entry_key(&self.fingerprint, key))?;
        // Only code, and the code of that function: anything else is
        // compiled again.
        if !ryvex_codegen::reuse::decode(&bytes).is_ok_and(|(f, _)| f.name == name) {
            return None;
        }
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
    let level = level_of(req.level).ok_or(format!("unknown level {}", req.level))?;
    let expected = fingerprint(&req.target, level as u8);
    if req.fingerprint != expected {
        return Err(format!(
            "refused: the fingerprint of the request ({}) is not that of this worker for {} -O{} ({}): \
             another version or another build of RYVEX",
            short(&req.fingerprint),
            req.target,
            req.level,
            short(&expected)
        ));
    }
    // The layout of the code of a build at that level (the keys have it).
    let _layout = ryvex_codegen::layout::scoped(ryvex_codegen::layout::for_build(level as u8)?);
    // And the extensions of the processor the build allows (the keys have
    // them too).
    let cpu = ryvex_codegen::cpu::Features::parse_names(&req.cpu)
        .ok_or(format!("the extensions of the processor of the request ({}) are unknown here", req.cpu))?;
    let _cpu = ryvex_codegen::cpu::scoped(cpu);
    // And the realignment of the stack (the keys have it too).
    let _realign = ryvex_codegen::realign::scoped(req.realign);
    // And the instruction set of ARMv7 (the keys have it too).
    let _thumb = ryvex_codegen::thumb::scoped(req.thumb);
    // And the version of 32-bit ARM and its floats (the keys have them too).
    let arm = ryvex_codegen::arm::Profile::parse_name(&req.arm)
        .ok_or(format!("the version of ARM of the request ({}) is unknown here", req.arm))?;
    let _arm = ryvex_codegen::arm::scoped(arm);
    // And the frame pointer of x86-64 (the keys have it too).
    let _frame = ryvex_codegen::frame_pointer::scoped(req.frame_pointer);
    let _zone = ryvex_codegen::red_zone::scoped(req.red_zone);
    let _probes = ryvex_codegen::stack_probes::scoped(req.stack_probes);
    let _zeros = ryvex_codegen::zero_regs::scoped(ryvex_codegen::zero_regs::Which::named(&req.zero_regs)?);
    let protection = ryvex_codegen::branch_protection::Protection::from_byte(req.protection);
    let _protection = ryvex_codegen::branch_protection::scoped(protection.ok_or("a protection of no name")?);
    let _tables = ryvex_codegen::switches::scoped(req.jump_tables);
    let _stack = ryvex_codegen::overalign::scoped(req.stack_align.into());
    let barriers = ryvex_codegen::speculation::Barriers::from_byte(req.speculation);
    let _barriers = ryvex_codegen::speculation::scoped(barriers.ok_or("thunks of no name")?);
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

fn short(s: &str) -> &str {
    &s[..s.len().min(12)]
}

/// The answer of a worker that keeps nothing to a frame: never a panic.
#[cfg(test)]
pub fn answer(kind: Kind, payload: &[u8]) -> (Kind, Vec<u8>) {
    let (kind, payload, _) = answer_with(kind, payload, &Arc::new(WorkerCache::none()));
    (kind, payload)
}

/// What a worker compiled for a request, to write to the directory of its
/// cache once it has answered, and how many functions it had kept.
#[derive(Default)]
pub struct ToKeep {
    /// The key of the entry, the name of the function, its code.
    pub entries: Vec<(String, String, Vec<u8>)>,
    pub from_cache: usize,
}

/// The answer of a worker to a frame, with what it keeps: never a panic.
pub fn answer_with(kind: Kind, payload: &[u8], kept: &Arc<WorkerCache>) -> (Kind, Vec<u8>, ToKeep) {
    let refuse = |message: String| {
        let mut w = Writer::new();
        w.str(&message);
        (Kind::Refused, w.bytes, ToKeep::default())
    };
    if kind != Kind::Request {
        return refuse(format!("a worker answers requests, not frames of kind {kind:?}"));
    }
    let req = match Request::from_bytes(payload) {
        Ok(req) => req,
        Err(e) => return refuse(e),
    };
    match compile_request_with(&req, kept) {
        Ok((all, from_cache)) => {
            let mut keep = ToKeep { from_cache: from_cache.iter().filter(|&&k| k).count(), ..ToKeep::default() };
            for (c, &was_kept) in all.iter().zip(&from_cache) {
                if !was_kept && kept.keeps() {
                    keep.entries.push((
                        worker_cache::entry_key(&req.fingerprint, &c.key),
                        c.name.clone(),
                        c.code.clone(),
                    ));
                }
            }
            (Kind::Compiled, compiled_to_bytes(&all), keep)
        }
        Err(e) => refuse(e),
    }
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

    fn give(&self) {
        *self.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.freed.notify_one();
    }
}

/// Serves one connection: one request, one answer.
fn serve_connection(mut stream: TcpStream, slots: &Slots, kept: &Arc<WorkerCache>, quiet: bool) {
    let _ = stream.set_write_timeout(Some(WORKER_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".into());
    let started = Instant::now();
    // A deadline for the whole request: a client that sends a byte now and
    // then does not hold a connection for long.
    let deadline = Instant::now() + WORKER_TIMEOUT;
    let (kind, payload, keep) = match read_frame(&mut Deadlined { stream: &stream, deadline }, MAX_FRAME) {
        Ok((kind, payload)) => {
            slots.take();
            let answer = answer_with(kind, &payload, kept);
            slots.give();
            answer
        }
        Err(e) => {
            let mut w = Writer::new();
            w.str(&e);
            (Kind::Refused, w.bytes, ToKeep::default())
        }
    };
    if !quiet {
        if kind == Kind::Refused {
            let why = Reader::new(&payload).str().unwrap_or_default();
            eprintln!("     ryvex worker: refused {peer}: {why}");
        } else {
            let n = compiled_from_bytes(&payload).map(|c| c.len()).unwrap_or(0);
            let seconds = started.elapsed().as_secs_f64();
            eprintln!(
                "     ryvex worker: {n} functions for {peer} in {seconds:.2}s, {} from its cache",
                keep.from_cache
            );
        }
    }
    let _ = write_frame(&mut stream, kind, &payload);
    // Written once the build has its answer.
    kept.write(&keep.entries);
}

/// Serves the connections of `listener`, `threads` compiling at once, with
/// what the worker keeps.
pub fn serve(listener: TcpListener, threads: usize, kept: Arc<WorkerCache>, quiet: bool) {
    let slots = Arc::new(Slots { free: Mutex::new(threads.max(1)), freed: Condvar::new() });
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
        kept.sweep_if_due();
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
            let mut w = Writer::new();
            w.str("the worker is busy");
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let _ = write_frame(&mut stream, Kind::Refused, &w.bytes);
            continue;
        }
        let (slots, still_open, kept) = (slots.clone(), open.clone(), kept.clone());
        let spawned = std::thread::Builder::new().name("ryvex-worker".into()).stack_size(STACK).spawn(move || {
            serve_connection(stream, &slots, &kept, quiet);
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
            .spawn(move || serve(listener, 1, Arc::new(WorkerCache::none()), true))
            .map_err(|e| format!("a local worker: {e}"))?;
    }
    Ok(addresses)
}

/// `ryvex worker --listen ADDR [--threads N] [--cache DIR] [--cache-life POLICY]
/// [--cache-max SIZE] [--cache-memory SIZE]`.
pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut listen = None;
    let mut threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let mut cache = worker_cache::Options::default();
    while !args.is_empty() {
        let a = args.remove(0);
        match a.as_str() {
            "--listen" if !args.is_empty() => listen = Some(args.remove(0)),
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
    let listener = TcpListener::bind(&listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let kept = Arc::new(WorkerCache::open(&cache, ryvex_cache::Policy::from_env()?)?);
    // Computed now, so that the first request does not wait for it.
    let _ = executable_digest();
    eprintln!("     ryvex worker listening on {addr} ({threads} at once, ryvex {})", reuse::VERSION);
    eprintln!("     ryvex worker: {}", kept.describe());
    serve(listener, threads, kept.clone(), false);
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
}

/// Takes `--workers ADDR,ADDR`, `--jobs N` and `--worker-timeout S` out of
/// the arguments; `None` without workers.
pub fn take_options(args: &mut Vec<String>) -> Result<Option<Options>, String> {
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
    if workers.is_empty() && jobs == 0 {
        return Ok(None);
    }
    Ok(Some(Options { workers, jobs, timeout }))
}

/// A reader whose reads end at a deadline.
struct Deadlined<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for Deadlined<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut s = self.stream;
        s.read(buf)
    }
}

/// Sends a request to a worker and reads its answer.
pub fn exchange(addr: &str, request: &[u8], timeout: Duration) -> Result<Vec<Compiled>, String> {
    let deadline = Instant::now() + timeout;
    let socket =
        addr.to_socket_addrs().map_err(|e| format!("{addr}: {e}"))?.next().ok_or(format!("{addr}: no address"))?;
    let stream = TcpStream::connect_timeout(&socket, timeout.min(Duration::from_secs(10)))
        .map_err(|e| format!("cannot reach the worker: {e}"))?;
    let _ = stream.set_nodelay(true);
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    write_frame(&mut &stream, Kind::Request, request).map_err(|e| format!("sending the request: {e}"))?;
    let (kind, payload) = read_frame(&mut Deadlined { stream: &stream, deadline }, MAX_FRAME)?;
    match kind {
        Kind::Compiled => compiled_from_bytes(&payload),
        Kind::Refused => Err(Reader::new(&payload).str().unwrap_or_else(|_| "refused, damaged reason".into())),
        Kind::Request => Err("the worker answered with a request".into()),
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
    pub sent: usize,
    pub received: usize,
    pub seconds: f64,
    pub error: Option<String>,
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

/// The side of the build: sends batches, gathers the code.
pub struct Client {
    options: Options,
    target: String,
    level: u8,
    started: RefCell<Option<Vec<String>>>,
    pub report: RefCell<Report>,
}

impl Client {
    pub fn new(options: Options, target: Target, level: ryvex_opt::Level) -> Client {
        Client {
            options,
            target: target.name(),
            level: level as u8,
            started: RefCell::new(None),
            report: Default::default(),
        }
    }

    /// The addresses of the workers, those of this process started now.
    fn addresses(&self) -> Result<Vec<String>, String> {
        let mut started = self.started.borrow_mut();
        if started.is_none() {
            let mut all = self.options.workers.clone();
            all.extend(spawn_local(self.options.jobs)?);
            *started = Some(all);
        }
        Ok(started.clone().unwrap_or_default())
    }

    /// Compiles the functions of `module` at `wanted` (index, key) on the
    /// workers: the code of those that came back, by key, checked.
    pub fn dispatch(&self, module: &Module, backend: &str, wanted: &[(usize, String)]) -> HashMap<String, Vec<u8>> {
        let mut found = HashMap::new();
        if wanted.is_empty() {
            return found;
        }
        let started = Instant::now();
        let addresses = match self.addresses() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("     ryvex distributed: {e}: every function is compiled here");
                return found;
            }
        };
        let items: Vec<(usize, usize)> = wanted.iter().map(|(i, _)| (*i, module.functions[*i].size())).collect();
        let batches = partition(&items, addresses.len());
        let fingerprint = fingerprint(&self.target, self.level);
        let expected: HashMap<usize, &str> = wanted.iter().map(|(i, k)| (*i, k.as_str())).collect();
        let timeout = self.options.timeout;
        let (target, level) = (&self.target, self.level);
        // The threads that send the requests do not compile: the
        // extensions of this one go with each.
        let cpu = ryvex_codegen::cpu::current().names();
        let cpu = &cpu;
        let realign = ryvex_codegen::realign::current();
        let thumb = ryvex_codegen::thumb::current();
        let arm = ryvex_codegen::arm::current().name();
        let arm = &arm;
        let frame_pointer = ryvex_codegen::frame_pointer::current();
        let red_zone = ryvex_codegen::red_zone::allowed();
        let stack_probes = ryvex_codegen::stack_probes::current();
        let zero_regs = ryvex_codegen::zero_regs::current().map_or("skip", |w| w.name());
        let protection = ryvex_codegen::branch_protection::current().byte();
        let jump_tables = ryvex_codegen::switches::allowed();
        let stack_align = ryvex_codegen::overalign::stack() as u8;
        let speculation = ryvex_codegen::speculation::current().byte();
        let results: Vec<(WorkerReport, Vec<Compiled>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = addresses
                .iter()
                .zip(&batches)
                .filter(|(_, batch)| !batch.is_empty())
                .map(|(address, batch)| {
                    let fingerprint = &fingerprint;
                    scope.spawn(move || {
                        let t = Instant::now();
                        let request = Request {
                            fingerprint: fingerprint.clone(),
                            target: target.clone(),
                            level,
                            cpu: cpu.clone(),
                            realign,
                            thumb,
                            arm: arm.clone(),
                            frame_pointer,
                            red_zone,
                            stack_probes,
                            zero_regs: zero_regs.into(),
                            protection,
                            jump_tables,
                            stack_align,
                            speculation,
                            backend: backend.to_string(),
                            module: binary::module(&prune(module, batch)),
                            names: batch.iter().map(|&i| module.functions[i].name.clone()).collect(),
                        };
                        let result = exchange(address, &request.to_bytes(), timeout);
                        let (compiled, error) = match result {
                            Ok(c) => (c, None),
                            Err(e) => (vec![], Some(e)),
                        };
                        let report = WorkerReport {
                            address: address.clone(),
                            sent: batch.len(),
                            received: compiled.len(),
                            seconds: t.elapsed().as_secs_f64(),
                            error,
                        };
                        (report, compiled)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        let report = WorkerReport {
                            address: "?".into(),
                            sent: 0,
                            received: 0,
                            seconds: 0.0,
                            error: Some("the thread of a worker failed".into()),
                        };
                        (report, vec![])
                    })
                })
                .collect()
        });
        let by_name: HashMap<&str, Vec<usize>> = wanted.iter().fold(HashMap::new(), |mut m, (i, _)| {
            m.entry(module.functions[*i].name.as_str()).or_default().push(*i);
            m
        });
        let mut report = self.report.borrow_mut();
        for (mut worker, compiled) in results {
            let mut accepted = 0;
            for c in compiled {
                // Taken only under a key this build computed, for that
                // function, and only if it is code.
                let fits = by_name
                    .get(c.name.as_str())
                    .is_some_and(|indices| indices.iter().any(|i| expected.get(i) == Some(&c.key.as_str())));
                let decoded = ryvex_codegen::reuse::decode(&c.code).is_ok_and(|(f, _)| f.name == c.name);
                if fits && decoded {
                    found.insert(c.key, c.code);
                    accepted += 1;
                }
            }
            if accepted < worker.received && worker.error.is_none() {
                worker.error = Some(format!("{} answers did not fit what was asked", worker.received - accepted));
            }
            worker.received = accepted;
            report.workers.push(worker);
        }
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
        eprintln!(
            "     ryvex distributed: {sent} functions sent to {} workers in {:.2}s, {} used, {} from the cache, {} \
             compiled here",
            r.workers.len(),
            r.seconds,
            r.used,
            r.cached,
            r.here
        );
        for w in &r.workers {
            match &w.error {
                None => eprintln!("       {}: {} of {} in {:.2}s", w.address, w.received, w.sent, w.seconds),
                Some(e) => eprintln!(
                    "       {}: {} of {} in {:.2}s; the rest compiled here: {e}",
                    w.address, w.received, w.sent, w.seconds
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            cpu: "baseline".into(),
            realign: false,
            thumb: false,
            arm: ryvex_codegen::arm::Profile::DEFAULT.name(),
            frame_pointer: false,
            red_zone: true,
            stack_probes: false,
            zero_regs: "skip".into(),
            protection: 0,
            speculation: 0,
            jump_tables: true,
            stack_align: 16,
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

    /// The extensions of the processor go with a request: the worker makes
    /// the code of a build with `-msse4.1`, whose keys are not those of
    /// the baseline.
    #[test]
    fn the_extensions_of_the_processor_go_with_a_request() {
        use ryvex_codegen::cpu::{self, Features};
        let m = ryvex_ir::parse::module(
            "fn @mul(i32x4, i32x4) -> i32x4 {
b0:
  v0:i32x4 = param 0
  v1:i32x4 = param 1
  v2:i32x4 = vmul v0, v1
  ret v2
}
",
        )
        .unwrap();
        let target = x64();
        let sse41 = Features::BASELINE.with(Features::SSE4_1);
        let baseline = local(&m, target);
        let here = cpu::with(sse41, || local(&m, target));
        assert!(here.keys().all(|k| !baseline.contains_key(k)));
        let mut req = request(&m, target, &[0], "x86_64-linux");
        req.cpu = sse41.names();
        let back = Request::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(back, req);
        let compiled = compile_request(&back).unwrap();
        assert_eq!(here.get(&compiled[0].key), Some(&compiled[0].code));
        req.cpu = "avx512f".into();
        assert!(compile_request(&req).unwrap_err().contains("avx512f"));
    }

    /// The registers made 0 before a return go with a request: the worker
    /// gives the code of a build with `-fzero-call-used-regs=`, whose keys
    /// are not those of a build without.
    #[test]
    fn the_registers_made_zero_go_with_a_request() {
        use ryvex_codegen::zero_regs::{Which, scoped};
        let m = ryvex_ir::parse::module(
            "fn @product(i64, i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = param 1
  v2:i64 = mul v0, v1
  ret v2
}
",
        )
        .unwrap();
        let target = Target::parse("x86_64-linux").unwrap();
        let plain = local(&m, target);
        let here = {
            let _zeros = scoped(Which::named("used-gpr").unwrap());
            local(&m, target)
        };
        assert!(here.keys().all(|k| !plain.contains_key(k)));
        let mut req = request(&m, target, &[0], "x86_64-linux");
        for (name, wanted, other) in [("used-gpr", &here, &plain), ("skip", &plain, &here)] {
            req.zero_regs = name.into();
            assert_eq!(Request::from_bytes(&req.to_bytes()).unwrap(), req);
            let compiled = compile_request(&req).unwrap();
            assert_eq!(wanted.get(&compiled[0].key), Some(&compiled[0].code));
            assert!(!other.contains_key(&compiled[0].key));
        }
        req.zero_regs = "some".into();
        assert!(compile_request(&req).is_err());
    }

    /// The realignment of the stack goes with a request: the worker makes
    /// the code of a build of i686 with `-mstackrealign`, whose keys are
    /// not those of a build without.
    #[test]
    fn the_realignment_of_the_stack_goes_with_a_request() {
        use ryvex_codegen::realign;
        let m = ryvex_ir::parse::module(
            "fn @twice(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = call @other(v0)
  v2:i32 = add v1, v0
  ret v2
}
",
        )
        .unwrap();
        let target = Target::parse("i686-linux").unwrap();
        let plain = local(&m, target);
        let here = realign::with(true, || local(&m, target));
        assert!(here.keys().all(|k| !plain.contains_key(k)));
        let mut req = request(&m, target, &[0], "i686-linux");
        req.realign = true;
        let back = Request::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(back, req);
        let compiled = compile_request(&back).unwrap();
        assert_eq!(here.get(&compiled[0].key), Some(&compiled[0].code));
        req.realign = false;
        let compiled = compile_request(&req).unwrap();
        assert_eq!(plain.get(&compiled[0].key), Some(&compiled[0].code));
    }

    /// Thumb-2 goes with a request: the worker makes the code of a build of
    /// ARMv7 with `-mthumb`, whose keys are not those of a build in A32.
    #[test]
    fn thumb_goes_with_a_request() {
        use ryvex_codegen::thumb;
        let m = ryvex_ir::parse::module(
            "fn @twice(i32) -> i32 {
b0:
  v0:i32 = param 0
  v1:i32 = call @other(v0)
  v2:i32 = add v1, v0
  ret v2
}
",
        )
        .unwrap();
        let target = Target::parse("armv7-linux").unwrap();
        let plain = local(&m, target);
        let here = thumb::with(true, || local(&m, target));
        assert!(here.keys().all(|k| !plain.contains_key(k)));
        let mut req = request(&m, target, &[0], "armv7-linux");
        req.thumb = true;
        let back = Request::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(back, req);
        let compiled = compile_request(&back).unwrap();
        assert_eq!(here.get(&compiled[0].key), Some(&compiled[0].code));
        req.thumb = false;
        let compiled = compile_request(&req).unwrap();
        assert_eq!(plain.get(&compiled[0].key), Some(&compiled[0].code));
        assert_ne!(here.values().next(), plain.values().next());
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
        let address = spawn_local(1).unwrap().remove(0);
        let req = request(&m, target, &[0, 1, 2], "x86_64-linux");
        let compiled = exchange(&address, &req.to_bytes(), Duration::from_secs(60)).unwrap();
        assert_eq!(compiled.len(), 3);
        assert!(compiled.iter().all(|c| here.get(&c.key) == Some(&c.code)));
        let mut other = req.clone();
        other.fingerprint = "0".repeat(64);
        assert!(exchange(&address, &other.to_bytes(), Duration::from_secs(60)).unwrap_err().contains("fingerprint"));
        // Garbage instead of a frame: refused, and the worker serves on.
        let mut s = TcpStream::connect(&address).unwrap();
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        let (kind, _) = read_frame(&mut s, MAX_FRAME).unwrap();
        assert_eq!(kind, Kind::Refused);
        assert_eq!(exchange(&address, &req.to_bytes(), Duration::from_secs(60)).unwrap().len(), 3);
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
        let e = exchange(&address, b"x", Duration::from_millis(300)).unwrap_err();
        assert!(started.elapsed() < Duration::from_millis(1400), "{e}");
        keep.join().unwrap();
    }
}
