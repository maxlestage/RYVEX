//! The units that workers compile whole: those of C for `ryvex cc
//! --workers`, those of LLVM IR for `ryvex c++` and `ryvex swiftc`.
//!
//! `ryvex ir build` has its workers compile the machine code of each
//! function ([`crate::dist`]), and optimizes the module itself. For a unit of
//! C at `-O2` nearly all the time goes to the optimizer, so here a worker
//! gets the unit as soon as it is preprocessed ([`ryvex_c::Preprocessed`]),
//! and answers with its object. The build keeps what reads its files: the
//! preprocessor, the assembly out of the functions, the link. The object is
//! the one the build would have made, byte for byte: the same code makes
//! it, from the same unit, with the settings the unit is sent with
//! ([`Settings`]).
//!
//! A build asks all its workers at once whether they hold the object of the
//! unit, under a key that is all it is made from, and whether they are free
//! ([`Question`]). One that holds it gives it. Else the unit goes to a free
//! one, the first of an order that the key gives, so that the units that
//! come back find the worker that had them. When all of them compile already
//! as much as they can, the build compiles the unit itself: a `make -j`
//! with more jobs than processors has something to do on both sides.
//!
//! What has something to say, an error or a warning, is compiled by the
//! build: what is said shows the lines of the sources, which stay there.
//!
//! Without `-g`, the key leaves out where the tokens are
//! ([`ryvex_c::Preprocessed::key`]): an edit of a comment finds the object
//! made before it.
//!
//! The C++ and the Swift are read here by clang++ and swiftc, which write
//! LLVM IR: that text is the unit ([`IrUnit`]), with its debugging
//! information, and its key. What has assembly out of its functions stays
//! here, since assembly may name files.

use crate::dist::{self, Answer, Done, Kind, Options, Origin};
use crate::settings::Settings;
use crate::worker_cache::{self, WorkerCache};
use ryvex_c::Preprocessed;
use ryvex_codegen::Target;
use ryvex_ir::binary::{Reader, Writer};
use ryvex_ir::reuse;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a build waits for a worker to say whether it holds a unit and is
/// free: less than what compiling the unit here would take, for most.
const PATIENCE: Duration = Duration::from_secs(2);

fn damaged() -> String {
    "a damaged request".into()
}

/// What a build asks of the object of a unit, besides the settings.
#[derive(Clone, Debug, PartialEq)]
pub struct Asked {
    /// With `-g`, the directory that the debugging information names.
    pub debug: Option<String>,
    /// For a program that the command links, and not for `-c`.
    pub linked: bool,
    /// Whether the symbols the unit defines are hidden but where it says
    /// otherwise (`-fvisibility=hidden`).
    pub hidden: bool,
}

/// A unit for a worker.
#[derive(Clone, Debug, PartialEq)]
pub struct Unit {
    pub origin: Origin,
    pub settings: Settings,
    /// What the optimizer reads of the options
    /// ([`ryvex_c::Options::optimizer_to_bytes`]).
    pub options: Vec<u8>,
    pub asked: Asked,
    /// The unit ([`Preprocessed::to_bytes`]).
    pub unit: Vec<u8>,
}

impl Unit {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        w.raw(self.settings.bytes());
        w.raw(&self.options);
        w.opt_str(self.asked.debug.as_deref());
        w.bool(self.asked.linked);
        w.bool(self.asked.hidden);
        w.raw(&self.unit);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Unit, String> {
        let r = &mut Reader::new(bytes);
        let bad = |_| damaged();
        let unit = Unit {
            origin: Origin::read(r)?,
            settings: Settings::of_bytes(r.raw().map_err(bad)?.to_vec()),
            options: r.raw().map_err(bad)?.to_vec(),
            asked: Asked {
                debug: r.opt_str().map_err(bad)?,
                linked: r.bool().map_err(bad)?,
                hidden: r.bool().map_err(bad)?,
            },
            unit: r.raw().map_err(bad)?.to_vec(),
        };
        if r.at_end() { Ok(unit) } else { Err(damaged()) }
    }

    /// The key of its object: all it is made from, but the version of RYVEX
    /// (the workers of another one refuse the unit). `pre` is the unit
    /// itself, whose own key depends on the version of 32-bit ARM of the
    /// settings.
    fn key(&self, pre: &Preprocessed) -> String {
        let made_for = [self.asked.linked as u8, self.asked.hidden as u8, self.origin.level];
        let common = [&b"unit of C"[..], self.settings.bytes(), &self.options, &made_for];
        match &self.asked.debug {
            Some(dir) => reuse::key(&[&common[..], &[b"-g", dir.as_bytes(), &self.unit]].concat()),
            None => reuse::key(&[&common[..], &[&pre.key()]].concat()),
        }
    }
}

/// A unit of LLVM IR for a worker.
#[derive(Clone, Debug, PartialEq)]
pub struct IrUnit {
    pub origin: Origin,
    /// Where the code is aligned ([`ryvex_codegen::layout`]): all the rest is
    /// in the text, or follows from the options.
    pub layout: u8,
    /// Whether the text has debugging information to write.
    pub debug: bool,
    pub text: String,
}

impl IrUnit {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        w.u8(self.layout);
        w.bool(self.debug);
        w.str(&self.text);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<IrUnit, String> {
        let r = &mut Reader::new(bytes);
        let bad = |_| damaged();
        let unit = IrUnit {
            origin: Origin::read(r)?,
            layout: r.u8().map_err(bad)?,
            debug: r.bool().map_err(bad)?,
            text: r.str().map_err(bad)?,
        };
        if r.at_end() { Ok(unit) } else { Err(damaged()) }
    }

    fn key(&self) -> String {
        let made_for = [self.origin.level, self.layout, self.debug as u8];
        reuse::key(&[&b"unit of LLVM IR"[..], &made_for, self.text.as_bytes()])
    }
}

/// What a worker makes of a unit.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Made {
    pub object: Vec<u8>,
    /// The `asm("...")` out of the functions: the build assembles it and
    /// joins it to the object.
    pub assembly: String,
}

impl Made {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.object);
        w.str(&self.assembly);
        w.bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Made> {
        let r = &mut Reader::new(bytes);
        let made = Made { object: r.raw().ok()?.to_vec(), assembly: r.str().ok()? };
        (r.at_end() && !made.object.is_empty()).then_some(made)
    }
}

/// Does the worker hold the object of this key, and is it free?
struct Question {
    origin: Origin,
    key: String,
}

impl Question {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        w.str(&self.key);
        w.bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Question, String> {
        let r = &mut Reader::new(bytes);
        let question = Question { origin: Origin::read(r)?, key: r.str().map_err(|_| damaged())? };
        if r.at_end() { Ok(question) } else { Err(damaged()) }
    }
}

/// The answers to a [`Question`], by the first byte; [`HELD`] comes before
/// what the worker made.
const BUSY: u8 = 0;
const FREE: u8 = 1;
const HELD: u8 = 2;

/// The answers to a [`Unit`], by the first byte; [`MADE`] comes before the
/// key and what the worker made.
const SAYS: u8 = 0;
const MADE: u8 = 1;

/// Makes the object of a preprocessed unit, as `ryvex cc -c` does;
/// `Ok(None)` when there is something to say of it. The settings are those
/// of the thread. The second value: whether a unit of the same key could
/// have something to say.
fn make(unit: &Unit, pre: Preprocessed, target: Target) -> Result<Option<(Made, bool)>, String> {
    let options = ryvex_c::Options::optimizer_from_bytes(&unit.options).ok_or_else(damaged)?;
    if options.target() != target || pre.target() != target || options.opt as u8 != unit.origin.level {
        return Err("a request for two targets, or two levels".into());
    }
    let (mut compiled, info) = if unit.asked.debug.is_some() {
        match ryvex_c::lower_debug(pre) {
            Ok((compiled, info)) => (compiled, Some(info)),
            Err(_) => return Ok(None),
        }
    } else {
        match ryvex_c::lower(pre) {
            Ok(compiled) => (compiled, None),
            Err(_) => return Ok(None),
        }
    };
    let depends = compiled.unsaid;
    if !compiled.warnings.is_empty() || ryvex_c::optimize_unit(&mut compiled, &options).is_err() {
        return Ok(None);
    }
    let _dir = crate::cdebug::in_directory(unit.asked.debug.clone());
    let debug = info.as_ref().map(|i| (i, options.opt != ryvex_opt::Level::O0));
    let object = crate::cc::object_of_unit(&mut compiled, target, &unit.asked, debug)?;
    Ok(Some((Made { object, assembly: compiled.assembly }, depends)))
}

/// Where a worker keeps an object: nowhere it keeps what builds give, which
/// is code of functions.
fn entry_of(origin: &Origin, key: &str) -> String {
    worker_cache::entry_key(&format!("units {}", origin.fingerprint), key)
}

/// The answer of a worker to a [`Question`]; `free`: whether it would
/// compile at once.
pub fn answer_question(payload: &[u8], kept: &Arc<WorkerCache>, free: bool) -> Result<Answer, String> {
    let question = Question::from_bytes(payload)?;
    question.origin.check()?;
    let entry = entry_of(&question.origin, &question.key);
    let held = kept.get(&entry).filter(|b| Made::from_bytes(b).is_some());
    let done = Done::UnitState { held: held.is_some(), free };
    let payload = match held {
        Some(made) => [&[HELD][..], &made].concat(),
        None => vec![if free { FREE } else { BUSY }],
    };
    Ok(Answer { kind: Kind::UnitState, payload, entries: vec![], done })
}

/// The answer of a worker to a [`Unit`].
pub fn answer_unit(payload: &[u8], kept: &Arc<WorkerCache>) -> Result<Answer, String> {
    let unit = Unit::from_bytes(payload)?;
    unit.origin.check()?;
    let target = Target::parse(&unit.origin.target).ok_or(format!("unknown target {}", unit.origin.target))?;
    let pre = Preprocessed::from_bytes(&unit.unit).ok_or_else(damaged)?;
    unit.settings.with(|| {
        let key = unit.key(&pre);
        answer_made(&unit.origin, &key, kept, || make(&unit, pre, target))
    })
}

/// The answer of a worker to an [`IrUnit`].
pub fn answer_ir(payload: &[u8], kept: &Arc<WorkerCache>) -> Result<Answer, String> {
    let unit = IrUnit::from_bytes(payload)?;
    unit.origin.check()?;
    let layout = ryvex_codegen::layout::Layout::of_key(unit.layout).ok_or_else(damaged)?;
    let level = match unit.origin.level {
        0 => "-O0",
        1 => "-O1",
        2 => "-O2",
        _ => return Err(damaged()),
    };
    answer_made(&unit.origin, &unit.key(), kept, || {
        let _layout = ryvex_codegen::layout::scoped(layout);
        // What is wrong or left aside is said where the build runs.
        let object = crate::ir::object_of_a_build(&unit.text, level, unit.debug);
        Ok(object.ok().map(|object| (Made { object, assembly: String::new() }, false)))
    })
}

/// The object of a unit, from what the worker keeps or by `make`.
fn answer_made(
    origin: &Origin,
    key: &str,
    kept: &Arc<WorkerCache>,
    make: impl FnOnce() -> Result<Option<(Made, bool)>, String>,
) -> Result<Answer, String> {
    let entry = entry_of(origin, key);
    let made = |made: &[u8]| [&[MADE][..], key.as_bytes(), made].concat();
    if let Some(bytes) = kept.get(&entry).filter(|b| Made::from_bytes(b).is_some()) {
        let done = Done::Unit { made: true, from_cache: true };
        return Ok(Answer { kind: Kind::UnitMade, payload: made(&bytes), entries: vec![], done });
    }
    let out = catch_unwind(AssertUnwindSafe(make))
        .map_err(|_| "the compiler failed (a panic) on the unit of the request")??;
    let done = Done::Unit { made: out.is_some(), from_cache: false };
    let Some((out, depends)) = out else {
        return Ok(Answer { kind: Kind::UnitMade, payload: vec![SAYS], entries: vec![], done });
    };
    let bytes = out.to_bytes();
    let payload = made(&bytes);
    let mut entries = vec![];
    // With `depends`, the lines and the files the key leaves out decide
    // whether something is said.
    if !depends && kept.keeps() {
        kept.put(&entry, &bytes);
        entries.push((entry, "unit".to_string(), bytes));
    }
    Ok(Answer { kind: Kind::UnitMade, payload, entries, done })
}

/// The workers of a build, for its units.
pub struct Workers {
    options: Options,
    /// Whether the build says what they do.
    explain: bool,
    /// Whether it says why one does not answer.
    complain: bool,
}

/// How one of them answered a [`Question`].
enum State {
    Held(Made),
    Free,
    Busy,
}

impl Workers {
    pub fn new(options: Options, explain: bool, complain: bool) -> Workers {
        Workers { options, explain, complain: complain || explain }
    }

    fn say(&self, name: &str, what: &str) {
        eprintln!("     ryvex distributed: {name}: {what}");
    }

    /// The workers, the first the one this key goes to when they are free:
    /// always the same, whichever the others are.
    fn order(&self, key: &str) -> Vec<&String> {
        let mut all: Vec<(String, &String)> =
            self.options.workers.iter().map(|w| (reuse::key(&[key.as_bytes(), w.as_bytes()]), w)).collect();
        all.sort();
        all.into_iter().map(|(_, w)| w).collect()
    }

    /// The object of a unit made by a worker; `None`: the build is to
    /// compile it. The settings are those of this thread.
    pub fn make(&self, pre: &Preprocessed, options: &ryvex_c::Options, asked: Asked, name: &str) -> Option<Made> {
        let target = options.target();
        let level = options.opt as u8;
        let origin = Origin { fingerprint: dist::fingerprint(&target.name(), level), target: target.name(), level };
        let settings = Settings::current();
        let unit = Unit { origin, settings, options: options.optimizer_to_bytes(), asked, unit: pre.to_bytes()? };
        let key = unit.key(pre);
        self.through(&unit.origin, &key, Kind::Unit, || unit.to_bytes(), name)
    }

    /// The object of a file of LLVM IR, made by a worker as `ryvex ir build
    /// --object` makes it.
    pub fn make_ir(&self, text: String, level: u8, debug: bool, name: &str) -> Option<Vec<u8>> {
        // The target is in the text.
        let target = "LLVM IR".to_string();
        let origin = Origin { fingerprint: dist::fingerprint(&target, level), target, level };
        let layout = ryvex_codegen::layout::for_build(level).ok()?.key();
        let unit = IrUnit { origin, layout, debug, text };
        let made = self.through(&unit.origin, &unit.key(), Kind::UnitIr, || unit.to_bytes(), name)?;
        made.assembly.is_empty().then_some(made.object)
    }

    /// The object of the unit of a key: from a worker that holds it, else
    /// by one that is free, which is sent `unit` in a frame of `kind`.
    fn through(
        &self,
        origin: &Origin,
        key: &str,
        kind: Kind,
        unit: impl FnOnce() -> Vec<u8>,
        name: &str,
    ) -> Option<Made> {
        let question = Question { origin: origin.clone(), key: key.to_string() }.to_bytes();
        let workers = self.order(key);
        let patience = self.options.timeout.min(PATIENCE);
        let states: Vec<Result<State, String>> = std::thread::scope(|scope| {
            let asked: Vec<_> =
                workers.iter().map(|address| scope.spawn(|| self.ask(address, &question, patience))).collect();
            asked.into_iter().map(|a| a.join().unwrap_or(Err("the thread of a worker failed".into()))).collect()
        });
        let mut free = None;
        for (address, state) in workers.iter().zip(states) {
            match state {
                Ok(State::Held(made)) => {
                    if self.explain {
                        self.say(name, &format!("{address} held its object"));
                    }
                    return Some(made);
                }
                Ok(State::Free) => free = free.or(Some(address)),
                Ok(State::Busy) => {}
                Err(e) if self.complain => self.say(name, &format!("{address}: {e}")),
                Err(_) => {}
            }
        }
        let Some(address) = free else {
            if self.explain {
                self.say(name, "compiled here, no worker is free");
            }
            return None;
        };
        let started = Instant::now();
        match self.send(address, kind, &unit(), key) {
            Ok(Some(made)) => {
                if self.explain {
                    self.say(name, &format!("compiled by {address} in {:.2}s", started.elapsed().as_secs_f64()));
                }
                Some(made)
            }
            Ok(None) => {
                if self.explain {
                    self.say(name, "compiled here, for what is to be said of it");
                }
                None
            }
            Err(e) => {
                if self.complain {
                    self.say(name, &format!("compiled here, {address} did not: {e}"));
                }
                None
            }
        }
    }

    fn ask(&self, address: &str, question: &[u8], patience: Duration) -> Result<State, String> {
        let (kind, answer) = dist::converse(address, &self.options.trust, Kind::UnitAsk, question, patience)?;
        match (kind, answer.split_first()) {
            (Kind::UnitState, Some((&HELD, made))) => {
                Made::from_bytes(made).map(State::Held).ok_or("a damaged answer".into())
            }
            (Kind::UnitState, Some((&FREE, []))) => Ok(State::Free),
            (Kind::UnitState, Some((&BUSY, []))) => Ok(State::Busy),
            _ => Err(format!("an answer that is none (a frame of kind {kind:?})")),
        }
    }

    fn send(&self, address: &str, kind: Kind, unit: &[u8], key: &str) -> Result<Option<Made>, String> {
        let options = &self.options;
        let (kind, answer) = dist::converse(address, &options.trust, kind, unit, options.timeout)?;
        match (kind, answer.split_first()) {
            (Kind::UnitMade, Some((&SAYS, []))) => Ok(None),
            (Kind::UnitMade, Some((&MADE, made))) => {
                let made = made.strip_prefix(key.as_bytes()).ok_or("an answer that is not of this unit")?;
                Made::from_bytes(made).map(Some).ok_or("a damaged answer".into())
            }
            _ => Err(format!("an answer that is none (a frame of kind {kind:?})")),
        }
    }
}
