//! The units that a worker compiles whole, as a build sends them: what it
//! asks first, and what it makes of the answers.
//!
//! A build asks all its workers at once whether they hold the object of the
//! unit, under a key that is all it is made from, and whether they are free
//! ([`Question`]). One that holds it gives it. Else the unit goes to a free
//! one, the first of an order that the key gives, so that the units that
//! come back find the worker that had them. When all of them compile already
//! as much as they can, the build compiles the unit itself: a `make -j`
//! with more jobs than processors has something to do on both sides.

use crate::frame::{self, Kind, Options, Origin};
use ryvex_ir::binary::{Reader, Writer};
use ryvex_ir::reuse;
use std::time::{Duration, Instant};

fn damaged() -> String {
    "a damaged request".into()
}

/// How long a build waits for a worker to say whether it holds a unit and is
/// free: less than what compiling the unit here would take, for most.
pub const PATIENCE: Duration = Duration::from_secs(2);

/// What a worker makes of a unit.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Made {
    pub object: Vec<u8>,
    /// The `asm("...")` out of the functions: the build assembles it and
    /// joins it to the object.
    pub assembly: String,
}

impl Made {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.object);
        w.str(&self.assembly);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Made> {
        let r = &mut Reader::new(bytes);
        let made = Made { object: r.raw().ok()?.to_vec(), assembly: r.str().ok()? };
        (r.at_end() && !made.object.is_empty()).then_some(made)
    }
}

/// Does the worker hold the object of this key, and is it free?
pub struct Question {
    pub origin: Origin,
    pub key: String,
}

impl Question {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.origin.write(&mut w);
        w.str(&self.key);
        w.bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Question, String> {
        let r = &mut Reader::new(bytes);
        let question = Question { origin: Origin::read(r)?, key: r.str().map_err(|_| damaged())? };
        if r.at_end() { Ok(question) } else { Err(damaged()) }
    }
}

/// The answers to a [`Question`], by the first byte; [`HELD`] comes before
/// what the worker made.
pub const BUSY: u8 = 0;

pub const FREE: u8 = 1;

pub const HELD: u8 = 2;

/// The answers to a [`Unit`], by the first byte; [`MADE`] comes before the
/// key and what the worker made.
pub const SAYS: u8 = 0;

pub const MADE: u8 = 1;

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

    /// Those that `RYVEX_WORKERS` names, for a compiler without options of
    /// RYVEX.
    pub fn of_environment(explain: bool) -> Result<Option<Workers>, String> {
        let Some(list) = std::env::var(frame::WORKERS_VARIABLE).ok().filter(|l| !l.is_empty()) else {
            return Ok(None);
        };
        let options = frame::take_options(&mut vec!["--workers".into(), list])?;
        Ok(options.map(|options| Workers::new(options, explain, false)))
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

    /// The object of the unit of a key: from a worker that holds it, else
    /// by one that is free, which is sent `unit` in a frame of `kind`.
    pub fn through(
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
        let (kind, answer) = frame::converse(address, &self.options.trust, Kind::UnitAsk, question, patience)?;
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
        let (kind, answer) = frame::converse(address, &options.trust, kind, unit, options.timeout)?;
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
