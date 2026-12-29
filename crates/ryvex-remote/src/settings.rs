//! What the options of a command set for the code generators, besides the
//! module, the target and the level: the extensions of the processor, the
//! frame pointer, the position of the code... Each is a setting of the thread
//! that compiles ([`ryvex_codegen::cpu`], [`ryvex_codegen::pic`]...).
//!
//! A build that has code made by a worker sends them all with it: the keys
//! of the code hold them, so that code made with others is never taken, and
//! what is not sent is only compiled twice.

use ryvex_codegen::{
    arm, branch_protection, cpu, frame_pointer, layout, opt_goal, overalign, pic, realign, red_zone, speculation,
    stack_probes, switches, thumb, tls, unwind, zero_regs,
};
use ryvex_ir::binary::{Reader, Writer};

/// The settings of a thread, as bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings(Vec<u8>);

const MODELS: [pic::Model; 3] = [pic::Model::Static, pic::Model::Pie, pic::Model::Pic];
const TLS: [tls::Model; 4] =
    [tls::Model::LocalExec, tls::Model::InitialExec, tls::Model::GeneralDynamic, tls::Model::LocalDynamic];
const GOALS: [opt_goal::Goal; 5] = [
    opt_goal::Goal::Speed,
    opt_goal::Goal::AggressiveSpeed,
    opt_goal::Goal::Size,
    opt_goal::Goal::AggressiveSize,
    opt_goal::Goal::BestDebugging,
];

/// 0 for nothing, else one more than the place in the list.
fn place<T: PartialEq>(all: &[T], x: Option<T>) -> u8 {
    x.and_then(|x| all.iter().position(|y| *y == x)).map_or(0, |i| i as u8 + 1)
}

/// What [`place`] wrote.
fn at<T: Copy>(all: &[T], i: u8) -> Result<Option<T>, String> {
    match i {
        0 => Ok(None),
        _ => all.get(i as usize - 1).copied().map(Some).ok_or(damaged()),
    }
}

fn damaged() -> String {
    "damaged settings".into()
}

impl Settings {
    /// Those of this thread now.
    pub fn current() -> Settings {
        let mut w = Writer::new();
        w.str(&cpu::current().names());
        w.str(&arm::current().name());
        w.str(zero_regs::current().map_or("skip", |z| z.name()));
        for on in [
            realign::current(),
            thumb::current(),
            frame_pointer::current(),
            red_zone::allowed(),
            stack_probes::current(),
            switches::allowed(),
            unwind::all(),
        ] {
            w.bool(on);
        }
        w.u8(branch_protection::current().byte());
        w.u8(speculation::current().byte());
        w.uint(overalign::stack().into());
        w.u8(layout::current().key());
        w.u8(place(&GOALS, opt_goal::current()));
        let position = pic::current();
        let pic::Position { model, hidden, protected, tls_get_addr, tls, whole } = &*position;
        w.u8(place(&MODELS, Some(*model)));
        for names in [hidden, protected] {
            w.uint(names.len() as u64);
            names.iter().for_each(|n| w.str(n));
        }
        w.bool(*tls_get_addr);
        w.u8(place(&TLS, *tls));
        w.bool(*whole);
        Settings(w.bytes)
    }

    /// Those that a build sent.
    pub fn of_bytes(bytes: Vec<u8>) -> Settings {
        Settings(bytes)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Runs `body` with these settings; an error when the bytes are none.
    pub fn with<T>(&self, body: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let bad = |_| damaged();
        let r = &mut Reader::new(&self.0);
        let names = r.str().map_err(bad)?;
        let cpu = cpu::Features::parse_names(&names)
            .ok_or(format!("the extensions of the processor of the request ({names}) are unknown here"))?;
        let _cpu = cpu::scoped(cpu);
        let name = r.str().map_err(bad)?;
        let arm = arm::Profile::parse_name(&name)
            .ok_or(format!("the version of ARM of the request ({name}) is unknown here"))?;
        let _arm = arm::scoped(arm);
        let _zeros = zero_regs::scoped(zero_regs::Which::named(&r.str().map_err(bad)?)?);
        let mut on = || r.bool().map_err(bad);
        let _realign = realign::scoped(on()?);
        let _thumb = thumb::scoped(on()?);
        let _frame = frame_pointer::scoped(on()?);
        let _zone = red_zone::scoped(on()?);
        let _probes = stack_probes::scoped(on()?);
        let _tables = switches::scoped(on()?);
        let _unwinding = unwind::scoped(on()?);
        let protection = branch_protection::Protection::from_byte(r.u8().map_err(bad)?);
        let _protection = branch_protection::scoped(protection.ok_or("a protection of no name")?);
        let barriers = speculation::Barriers::from_byte(r.u8().map_err(bad)?);
        let _barriers = speculation::scoped(barriers.ok_or("thunks of no name")?);
        let stack = u32::try_from(r.uint().map_err(bad)?).ok().filter(|s| matches!(s, 8 | 16));
        let _stack = overalign::scoped(stack.ok_or_else(damaged)?);
        let _layout = layout::scoped(layout::Layout::of_key(r.u8().map_err(bad)?).ok_or_else(damaged)?);
        let _goal = opt_goal::scoped(at(&GOALS, r.u8().map_err(bad)?)?);
        let model = at(&MODELS, r.u8().map_err(bad)?)?.ok_or_else(damaged)?;
        let mut names = || (0..r.count()?).map(|_| r.str()).collect::<Result<_, _>>();
        let (hidden, protected) = (names().map_err(bad)?, names().map_err(bad)?);
        let tls_get_addr = r.bool().map_err(bad)?;
        let tls = at(&TLS, r.u8().map_err(bad)?)?;
        let whole = r.bool().map_err(bad)?;
        if !r.at_end() {
            return Err(damaged());
        }
        let position = pic::Position { model, hidden, protected, tls_get_addr, tls, whole };
        let _position = Positioned::new(position);
        body()
    }
}

/// [`ryvex_codegen::pic::with`] for the rest of a scope: the position of
/// the code compiled on this thread until it is dropped.
pub struct Positioned(std::rc::Rc<ryvex_codegen::pic::Position>);

impl Positioned {
    pub fn new(position: ryvex_codegen::pic::Position) -> Positioned {
        let before = ryvex_codegen::pic::current();
        ryvex_codegen::pic::set(position);
        Positioned(before)
    }
}

impl Drop for Positioned {
    fn drop(&mut self) {
        ryvex_codegen::pic::set((*self.0).clone());
    }
}
