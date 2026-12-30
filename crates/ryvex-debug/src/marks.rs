//! What the marks for a debugger ([`ryvex_ir::Inst::Debug`]) and the map
//! the backend makes of the code ([`ryvex_codegen::srcmap`]) say together:
//! where each variable is over the code, the lines of the code, the code of
//! each inlined call; and the object of a module with the sections made from
//! them ([`object_with`]). The front-end of C (`ryvex cc -g`) and what reads
//! the metadata of LLVM IR ([`crate::metadata`]) use them the same way.

use crate::object as dw;
use ryvex_codegen::srcmap::{self, FunctionMap, Loc, Origin, Word};
use ryvex_codegen::{Arch, CompiledFunction, Os, Target};
use ryvex_ir::{DebugValue, Function, InlinedCall, Inst, Site};
use std::collections::HashMap;

/// What compiles a module for a target.
pub type Compile<'a> = &'a dyn Fn(&ryvex_ir::Module) -> ryvex_codegen::Result<ryvex_codegen::Object>;

/// Whether debugging information is written for a target: the
/// ELF targets of Linux and FreeBSD, but big-endian PowerPC64 in ELFv1,
/// whose symbols of functions name their descriptors.
pub fn supported(target: Target) -> bool {
    (target.os == Os::Linux || target.is_freebsd() && ryvex_codegen::freebsd::supported(target.arch))
        && target.abi == ryvex_codegen::Abi::Standard
        && matches!(
            target.arch,
            Arch::X86_64
                | Arch::Aarch64
                | Arch::Riscv64
                | Arch::Loongarch64
                | Arch::Ppc64le
                | Arch::Ppc64
                | Arch::Mips64el
                | Arch::Mips64
                | Arch::S390x
                | Arch::Sparc64
                | Arch::I686
                | Arch::Riscv32
                | Arch::Armv7
        )
}

/// The shape of the numbers of the debugging information of a target.
pub fn format(target: Target) -> crate::dwarf::Format {
    crate::dwarf::Format {
        address_size: (target.arch.pointer_bits() / 8) as u8,
        big_endian: target.arch.byte_order() == ryvex_ir::ByteOrder::Big,
    }
}

/// The module that the backend compiles: that of the marks for a debugger,
/// without them and without its lines, so that its code is the one of the
/// module without `-g`, under the same key of the cache; and, for each function that had some, the number of each of its values in
/// the module with the marks.
pub fn without_marks(module: &ryvex_ir::Module) -> (ryvex_ir::Module, HashMap<String, Vec<ryvex_ir::Value>>) {
    let mut bare = module.clone();
    let mut numbers = HashMap::new();
    for f in bare.functions.iter_mut().filter(|f| f.has_debug()) {
        let (g, old) = f.without_debug();
        numbers.insert(f.name.clone(), old);
        *f = g;
    }
    bare.functions.iter_mut().for_each(ryvex_ir::Function::forget_lines);
    (bare, numbers)
}

/// The object of a module compiled for `target`, with the sections `write`
/// makes from its code and the map of each of its functions, in the numbers
/// of the values of the module. `compile` is the backend.
pub fn object_with(
    module: &ryvex_ir::Module,
    target: Target,
    compile: Compile,
    write: impl FnOnce(&ryvex_codegen::Object, &[FunctionMap]) -> Vec<dw::Section>,
) -> Result<Vec<u8>, String> {
    // The values of its map are given back their numbers in the module.
    let (bare, numbers) = without_marks(module);
    let (obj, maps) = srcmap::collect(|| compile(&bare));
    let maps: Vec<FunctionMap> = maps
        .into_iter()
        .map(|m| {
            let old = numbers.get(&m.name);
            renumbered(m, old)
        })
        .collect();
    let mut obj = obj.map_err(|e| e.0)?;
    let left_out = ryvex_codegen::unwind::left_out();
    let mut sections = write(&obj, &maps);
    if matches!(target.arch, Arch::Riscv32 | Arch::Armv7) {
        let rules = |f: &ryvex_codegen::CompiledFunction| {
            let size = f.code.len() as u64;
            let found = maps.iter().rev().find(|m| m.name == f.name && m.size as u64 == size);
            Some(&*found?.frame.as_ref()?.rules)
        };
        sections.extend(frames(&obj, &rules, format(target))?);
    } else if !left_out.is_empty() {
        let left_out: HashMap<&str, &[_]> = left_out.iter().map(|(name, rules)| (&**name, &**rules)).collect();
        sections.extend(frames(&obj, &|f| left_out.get(&*f.name).copied(), format(target))?);
    }
    obj.data.extend(dw::data(&sections));
    ryvex_codegen::write_object(&obj).map_err(|e| e.0)
}

/// The code of a unit: the functions of its one section, one after the
/// other, each aligned; or each function, when one is in another section
/// (its own, or that of what the linker keeps).
pub fn pieces(obj: &ryvex_codegen::Object) -> Vec<(String, u64)> {
    if obj.functions.iter().any(|f| in_its_section(obj, f)) {
        obj.functions.iter().map(|f| (f.name.clone(), f.code.len() as u64)).collect()
    } else {
        let mut end = 0u64;
        for f in &obj.functions {
            end = end.next_multiple_of(f.align.max(1) as u64) + f.code.len() as u64;
        }
        obj.functions.first().map(|f| (f.name.clone(), end)).into_iter().collect()
    }
}

/// Whether a function is not among the others of the object, one after the
/// other in one section.
fn in_its_section(obj: &ryvex_codegen::Object, f: &CompiledFunction) -> bool {
    f.linkage == ryvex_ir::Linkage::Once || obj.section_of(&f.name).is_some() || obj.retains(&f.name)
}

/// The functions of an object that are parts of the one before them
/// ([`ryvex_ir::PartOf`]): that one, and where the code of the part starts
/// from the start of its code. A debugger is told of one function.
pub fn parts<'a>(module: &'a ryvex_ir::Module, obj: &'a ryvex_codegen::Object) -> HashMap<&'a str, (&'a str, u64)> {
    let part_of: HashMap<&str, &str> =
        module.functions.iter().filter_map(|f| Some((f.name.as_str(), f.part.as_ref()?.whole.as_str()))).collect();
    let mut out = HashMap::new();
    let mut end = 0u64;
    // The last function that is no part, and where it starts.
    let mut whole: Option<(&str, u64)> = None;
    for f in &obj.functions {
        if in_its_section(obj, f) {
            // Of no part, and between none and its function.
            whole = whole.filter(|w| !part_of.contains_key(f.name.as_str()) && w.0 != f.name);
            continue;
        }
        let start = end.next_multiple_of(f.align.max(1) as u64);
        end = start + f.code.len() as u64;
        match (part_of.get(f.name.as_str()), whole) {
            (Some(of), Some((name, from))) if *of == name => {
                out.insert(f.name.as_str(), (name, start - from));
            }
            (Some(_), _) => whole = None,
            (None, _) => whole = Some((&f.name, start)),
        }
    }
    out
}

/// Makes the code of `part` that of `f`, `by` after its start: its rows,
/// its blocks and the calls inlined in it with those of `f`. The variables
/// are left to the caller.
pub fn join(f: &mut dw::Function, mut part: dw::Function, by: u64) {
    move_scopes(&mut part.scopes, &mut part.inlined, by);
    f.scopes.append(&mut part.scopes);
    f.inlined.append(&mut part.inlined);
    if !f.files.is_empty() || !part.files.is_empty() || f.file != part.file {
        f.files.push((by, part.file));
        f.files.extend(part.files.iter().map(|r| (r.0 + by, r.1)));
    }
    f.rows.extend(part.rows.iter().map(|r| (r.0 + by, r.1)));
    f.columns.extend(part.columns.iter().map(|r| (r.0 + by, r.1)));
    f.size = by + part.size;
}

fn move_scopes(scopes: &mut [dw::Scope], inlined: &mut [dw::Inlined], by: u64) {
    let ranges = |list: &mut [(u64, u64)]| list.iter_mut().for_each(|r| *r = (r.0 + by, r.1 + by));
    let variables = |list: &mut [dw::Variable]| list.iter_mut().for_each(|v| move_location(&mut v.location, by));
    for s in scopes {
        ranges(&mut s.ranges);
        variables(&mut s.locals);
        move_scopes(&mut s.scopes, &mut s.inlined, by);
    }
    for c in inlined {
        ranges(&mut c.ranges);
        variables(&mut c.params);
        variables(&mut c.locals);
        move_scopes(&mut c.scopes, &mut c.inlined, by);
    }
}

pub fn move_location(location: &mut dw::Location, by: u64) {
    if let dw::Location::List(list) = location {
        list.iter_mut().for_each(|r| (r.0, r.1) = (r.0 + by, r.1 + by));
    }
}

/// Where a variable of a function of `size` bytes is, with where it is in
/// a part of it: `by` after its start, of `more` bytes.
pub fn join_location(f: &mut dw::Location, size: u64, part: dw::Location, by: u64, more: u64) {
    if *f == part && !matches!(part, dw::Location::List(_)) {
        return;
    }
    let list = |l: dw::Location, size: u64| match l {
        dw::Location::Expr(e) => vec![(0, size, e)],
        dw::Location::List(l) => l,
        dw::Location::Symbol(_) | dw::Location::None => vec![],
    };
    let mut all = list(std::mem::replace(f, dw::Location::None), size);
    all.extend(list(part, more).into_iter().map(|(from, to, e)| (from + by, to + by, e)));
    *f = dw::Location::List(all);
}

/// The map of a function compiled without its marks for the debugger, in
/// the numbers of its values with them (`old`: the value each value of the
/// function compiled was). A value the backend added has none: it is left
/// out.
fn renumbered(mut m: FunctionMap, old: Option<&Vec<ryvex_ir::Value>>) -> FunctionMap {
    let Some(old) = old else { return m };
    let back = |v: ryvex_ir::Value| old.get(v.index()).copied();
    for p in &mut m.places {
        if let Origin::Inst(v) = &mut p.1 {
            *v = back(*v).unwrap_or(ryvex_ir::Value(u32::MAX));
        }
    }
    m.values.retain_mut(|r| back(r.value).map(|v| r.value = v).is_some());
    m.slots.retain_mut(|s| back(s.value).map(|v| s.value = v).is_some());
    m
}

/// The expression of the place of a slot of the frame: its register plus
/// its offset, rounded down to its alignment for a slot aligned beyond what
/// the frame guarantees, as the code computes its address.
pub fn in_slot(slot: &srcmap::Slot) -> Vec<u8> {
    crate::dwarf::in_memory_rounded(slot.reg, slot.offset, slot.round)
}

/// `.debug_frame` of an object: an entry for each function whose rules are
/// known, where the tables of the unwinder have none.
fn frames<'a>(
    obj: &'a ryvex_codegen::Object,
    known: &dyn Fn(&'a ryvex_codegen::CompiledFunction) -> Option<&'a [(u32, ryvex_codegen::unwind::Cfi)]>,
    format: crate::dwarf::Format,
) -> Result<Option<dw::Section>, String> {
    use ryvex_codegen::unwind::{self, Cfi};
    let order = if format.big_endian { ryvex_ir::ByteOrder::Big } else { ryvex_ir::ByteOrder::Little };
    let Some(e) = unwind::entry(obj.arch) else { return Ok(None) };
    let rules: Vec<(u32, Cfi)> = e.rules.iter().map(|&r| (0, r)).collect();
    let initial = unwind::instructions(order, &rules, e.factor, "").map_err(|e| e.0)?;
    let common = crate::dwarf::FrameCommon { factor: e.factor, return_register: e.return_register, initial };
    let mut out = vec![];
    for f in &obj.functions {
        let size = f.code.len() as u64;
        let Some(rules) = known(f) else { continue };
        let instructions = unwind::instructions(order, rules, e.factor, &f.name).map_err(|e| e.0)?;
        out.push(dw::Frame { symbol: f.name.clone(), size, instructions });
    }
    Ok(dw::debug_frame(format, &common, &out))
}

/// A row of the lines of a function: from an offset of its code on, the
/// code is that of a line of a file; of several rows at one offset, that
/// of the highest priority counts (the last given of the same). The offset,
/// the priority, the file, the line and the column (0: not known).
pub type Row = (u64, i32, u32, u32, u32);

/// The priorities of the rows: the end of an inlined call (the deepest
/// first), its start (the deepest last), an instruction, a call.
pub const ROW_END: i32 = 0;

pub const ROW_START: i32 = 1 << 12;

const ROW_LINE: i32 = 1 << 20;

pub const ROW_CALL: i32 = 1 << 24;

/// The rows of a function for its entry, one at an offset, in order.
pub struct Settled {
    /// (offset, line).
    pub rows: Vec<(u64, u32)>,
    /// (offset, column), of those whose column is known.
    pub columns: Vec<(u64, u32)>,
    /// The offsets where the file of the rows changes, if any is not that
    /// of the function.
    pub files: Vec<(u64, u32)>,
}

/// The rows of a function of the file `file`.
pub fn settled_rows(mut rows: Vec<Row>, file: u32) -> Settled {
    rows.sort_by_key(|r| (r.0, r.1));
    let mut out: Vec<Row> = vec![];
    for row in rows {
        match out.last_mut() {
            Some(last) if last.0 == row.0 => *last = row,
            _ => out.push(row),
        }
    }
    Settled {
        files: if out.iter().all(|r| r.2 == file) { vec![] } else { out.iter().map(|r| (r.0, r.2)).collect() },
        columns: out.iter().filter(|r| r.4 > 0).map(|r| (r.0, r.4)).collect(),
        rows: out.into_iter().map(|r| (r.0, r.3)).collect(),
    }
}

/// The calls inlined in a function or in a call, each put in the scope of
/// it, the deepest, that has the most of its code, cut to the code of that
/// scope, and cut not to overlap those before it there: the entries of the
/// code of a function make a tree, as debuggers read them.
pub fn nested(scopes: &mut [dw::Scope], calls: Vec<dw::Inlined>) -> Vec<dw::Inlined> {
    let mut out = vec![];
    for call in calls {
        if let Some(call) = placed(scopes, call) {
            add_call(&mut out, call);
        }
    }
    out
}

/// A call put in the deepest of scopes that has the most of its code;
/// the call, if none has any.
fn placed(scopes: &mut [dw::Scope], mut call: dw::Inlined) -> Option<dw::Inlined> {
    let size = |r: &[(u64, u64)]| r.iter().map(|x| x.1 - x.0).sum::<u64>();
    let best = scopes
        .iter()
        .enumerate()
        .map(|(i, s)| (size(&intersect(&call.ranges, &s.ranges)), std::cmp::Reverse(i)))
        .max()
        .filter(|b| b.0 > 0);
    let Some(best) = best else {
        return Some(call);
    };
    let scope = &mut scopes[best.1.0];
    cut_call(&mut call, &scope.ranges);
    if let Some(call) = placed(&mut scope.scopes, call) {
        add_call(&mut scope.inlined, call);
    }
    None
}

/// A call added to those of a scope, without the code of those.
fn add_call(calls: &mut Vec<dw::Inlined>, mut call: dw::Inlined) {
    for other in calls.iter() {
        let rest = without_ranges(&call.ranges, &other.ranges);
        cut_call(&mut call, &rest);
    }
    if !call.ranges.is_empty() {
        calls.push(call);
    }
}

/// A call inlined, its scopes and the calls inside it, cut to ranges.
fn cut_call(call: &mut dw::Inlined, within: &[(u64, u64)]) {
    call.ranges = merged(intersect(&call.ranges, within));
    for s in &mut call.scopes {
        cut_scope(s, within);
    }
    for c in &mut call.inlined {
        cut_call(c, within);
    }
}

/// A scope, the scopes and the calls inside it, cut to ranges.
pub fn cut_scope(scope: &mut dw::Scope, within: &[(u64, u64)]) {
    scope.ranges = merged(intersect(&scope.ranges, within));
    for s in &mut scope.scopes {
        cut_scope(s, within);
    }
    for c in &mut scope.inlined {
        cut_call(c, within);
    }
}

/// The parts of ranges outside others (both in order).
pub fn without_ranges(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = vec![];
    for &(mut x, y) in a {
        for &(u, v) in &b[b.partition_point(|r| r.1 <= x)..] {
            if u >= y {
                break;
            }
            if u > x {
                out.push((x, u));
            }
            x = x.max(v);
            if x >= y {
                break;
            }
        }
        if x < y {
            out.push((x, y));
        }
    }
    out
}

/// The parts of ranges inside others (both in order).
pub fn intersect(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = vec![];
    for &(x, y) in a {
        for &(u, v) in b[b.partition_point(|r| r.1 <= x)..].iter().take_while(|r| r.0 < y) {
            out.push((x.max(u), y.min(v)));
        }
    }
    out
}

/// Ranges in order, those that touch or overlap made one.
pub fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort();
    let mut out: Vec<(u64, u64)> = vec![];
    for (a, z) in ranges {
        match out.last_mut() {
            Some(m) if a <= m.1 => m.1 = m.1.max(z),
            _ => out.push((a, z)),
        }
    }
    out
}

/// The parts of a track inside ranges.
pub fn clipped(track: &Track, ranges: &[(u64, u64)]) -> Track {
    let mut out = vec![];
    for &(x, y, what) in track {
        for &(from, to) in intersect(&[(x, y)], ranges).iter() {
            out.push((from, to, what));
        }
    }
    out
}

/// What a variable is, from one offset of the code to another, while it
/// is in scope: a value not known (`None`), or what a mark says.
pub type Track = Vec<(u64, u64, Option<DebugValue>)>;

/// The most states of variables at the start of blocks that are computed
/// for a function: the variables of one that has more are not known.
const MOST_STATES: usize = 1 << 28;

/// What the marks for the debugger say of a variable at a point of the
/// code: whether it is in scope, and what it holds (`None`: not known);
/// `None` for both before anything is known (a block not reached yet).
#[derive(Clone, Copy, Debug, PartialEq)]
struct State {
    scope: Option<bool>,
    value: Option<Option<DebugValue>>,
}

impl State {
    const TOP: State = State { scope: None, value: None };
    /// At the start of the function.
    const OUT: State = State { scope: Some(false), value: Some(None) };

    /// What holds after a mark.
    fn after(self, what: DebugValue) -> State {
        match what {
            DebugValue::Addr(_) => State { scope: Some(true), value: Some(Some(what)) },
            DebugValue::Declared => State { scope: Some(true), value: Some(None) },
            DebugValue::Out => State::OUT,
            DebugValue::Unknown => State { value: Some(None), ..self },
            DebugValue::Value(_) | DebugValue::Const(..) => State { value: Some(Some(what)), ..self },
            // The place of a call: no variable.
            DebugValue::Line(..) => self,
        }
    }

    /// What is known where two ways meet: in scope when both say so, the
    /// value both say, else not known.
    fn meet(self, other: State) -> State {
        let scope = match (self.scope, other.scope) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(a && b),
        };
        let value = match (self.value, other.value) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(if a == b { a } else { None }),
        };
        State { scope, value }
    }
}

/// Where the marks for the debugger of a function put each variable they
/// name (by its number), over the code: what holds at the start of each
/// block is what holds at the end of all its predecessors (a variable of
/// different values on two ways is not known), and each mark changes it
/// from the code of the instruction after it. The code of the blocks of
/// copies the backend adds on edges, and that before `body` (the prologue
/// and the code that receives the parameters), is in none.
pub fn tracks(f: &Function, map: &FunctionMap, body: Option<u64>) -> HashMap<u32, Track> {
    use ryvex_ir::analysis::Cfg;
    // The marks of each variable, by block, in order.
    let mut marked: std::collections::BTreeMap<u32, HashMap<ryvex_ir::Block, Vec<DebugValue>>> = Default::default();
    for b in f.block_ids() {
        for &v in &f.block(b).insts {
            if let Inst::Debug(var, what) = *f.inst(v)
                && !matches!(what, DebugValue::Line(..))
            {
                marked.entry(var).or_default().entry(b).or_default().push(what);
            }
        }
    }
    let n = marked.len();
    if n == 0 || n.saturating_mul(f.blocks.len()) > MOST_STATES {
        return HashMap::new();
    }
    let vars: Vec<u32> = marked.keys().copied().collect();
    let index = |var: u32| vars.binary_search(&var).expect("a variable of the marks");
    // What holds at the start of each block, to a fixed point: of each
    // variable alone, but where it is what holds at the start of the
    // function.
    let cfg = Cfg::new(f);
    let entry = f.entry();
    let preds: Vec<Vec<ryvex_ir::Block>> =
        f.block_ids().map(|b| if cfg.reachable(b) { cfg.live_preds(b) } else { vec![] }).collect();
    let mut start: Vec<Vec<(usize, State)>> = vec![vec![]; f.blocks.len()];
    for (k, blocks) in marked.values().enumerate() {
        let mut at_start = vec![State::TOP; f.blocks.len()];
        at_start[entry.index()] = State::OUT;
        let mut at_end = vec![State::TOP; f.blocks.len()];
        let end = |b: ryvex_ir::Block, start: State| match blocks.get(&b) {
            Some(marks) => marks.iter().fold(start, |s, &what| s.after(what)),
            None => start,
        };
        at_end[entry.index()] = end(entry, State::OUT);
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &cfg.rpo {
                if b == entry {
                    continue;
                }
                let s = preds[b.index()].iter().fold(State::TOP, |s, p| s.meet(at_end[p.index()]));
                let e = end(b, s);
                if s != at_start[b.index()] || e != at_end[b.index()] {
                    (at_start[b.index()], at_end[b.index()]) = (s, e);
                    changed = true;
                }
            }
        }
        for &b in &cfg.rpo {
            let s = at_start[b.index()];
            if s != State::OUT || blocks.contains_key(&b) {
                start[b.index()].push((k, s));
            }
        }
    }
    // The code of each block, and where the code of each instruction and
    // terminator starts.
    let size = map.size as u64;
    let mut code: HashMap<ryvex_ir::Block, (u64, u64)> = HashMap::new();
    let mut inst_at: HashMap<ryvex_ir::Value, u64> = HashMap::new();
    let mut term_at: HashMap<ryvex_ir::Block, u64> = HashMap::new();
    let mut open: Option<(ryvex_ir::Block, u64)> = None;
    for &(at, origin) in &map.places {
        let at = at as u64;
        match origin {
            Origin::Block(b) => {
                if let Some((p, from)) = open.take() {
                    code.insert(p, (from, at));
                }
                open = Some((b, at));
            }
            Origin::Inst(v) => {
                inst_at.entry(v).or_insert(at);
            }
            Origin::Term(b) => {
                term_at.entry(b).or_insert(at);
            }
        }
    }
    if let Some((p, from)) = open {
        code.insert(p, (from, size));
    }
    let body = body.unwrap_or(0);
    let mut out: HashMap<u32, Track> = HashMap::new();
    for &b in &cfg.rpo {
        let Some(&(from, to)) = code.get(&b) else { continue };
        let insts = &f.block(b).insts;
        let in_order = in_order(f, insts, &inst_at, (from, to));
        // Where each mark holds from: the code of the next instruction
        // that has some, at its place, or of the terminator.
        let mut marks: Vec<(u64, usize, DebugValue)> = vec![];
        let mut last = from;
        for (i, &v) in insts.iter().enumerate() {
            let Inst::Debug(var, what) = *f.inst(v) else { continue };
            if matches!(what, DebugValue::Line(..)) {
                continue;
            }
            let next = in_order.get(in_order.partition_point(|o| o.0 <= i)).map(|o| o.1);
            let at = next.or_else(|| term_at.get(&b).copied()).unwrap_or(to).clamp(last, to);
            last = at;
            marks.push((at, index(var), what));
        }
        let mut state: HashMap<usize, (State, u64)> = start[b.index()].iter().map(|&(k, s)| (k, (s, from))).collect();
        let mut add = |k: usize, a: u64, z: u64, s: State| {
            let a = a.max(body);
            if s.scope == Some(true) && a < z {
                out.entry(vars[k]).or_default().push((a, z, s.value.flatten()));
            }
        };
        for (at, k, what) in marks {
            let (s, since) = state[&k];
            add(k, since, at, s);
            state.insert(k, (s.after(what), at));
        }
        for (k, (s, since)) in state {
            add(k, since, to, s);
        }
    }
    for track in out.values_mut() {
        track.sort_by_key(|t| t.0);
        let mut merged: Track = vec![];
        for t in track.drain(..) {
            match merged.last_mut() {
                Some(m) if m.1 == t.0 && m.2 == t.2 => m.1 = t.1,
                _ => merged.push(t),
            }
        }
        *track = merged;
    }
    out
}

/// The instructions of a block whose code is in the order of the block,
/// each with its index and its offset. The backend may write the code of an
/// instruction far after its place (the next value of the counter of a loop,
/// at the end of it) or before: it says nothing of where the marks around it
/// are, and one that is late would delay all the marks after it, which would
/// show a value or an inlined call that is over. What has an effect, a call
/// first of all, stays in order; of the others between two of them, the most
/// that are in order count.
fn in_order(
    f: &Function,
    insts: &[ryvex_ir::Value],
    inst_at: &HashMap<ryvex_ir::Value, u64>,
    (from, to): (u64, u64),
) -> Vec<(usize, u64)> {
    let all: Vec<(usize, u64, bool)> = insts
        .iter()
        .enumerate()
        .filter(|(_, v)| !f.inst(**v).is_debug())
        .filter_map(|(i, v)| {
            let at = *inst_at.get(v).filter(|&&at| from <= at && at <= to)?;
            Some((i, at, f.inst(*v).has_side_effects()))
        })
        .collect();
    let mut out: Vec<(usize, u64)> = vec![];
    let mut k = 0;
    while k < all.len() {
        let fixed = all[k..].iter().position(|a| a.2).map_or(all.len(), |n| k + n);
        let low = out.last().map_or(from, |o| o.1);
        let high = all.get(fixed).map_or(to, |a| a.1);
        let between = all[k..fixed].iter().map(|a| (a.0, a.1)).filter(|a| low <= a.1 && a.1 <= high);
        out.extend(longest_in_order(&between.collect::<Vec<_>>()));
        if let Some(&(i, at, _)) = all.get(fixed)
            && at >= low
        {
            out.push((i, at));
        }
        k = fixed + 1;
    }
    out
}

/// The longest part of a list whose offsets never go down.
pub fn longest_in_order(list: &[(usize, u64)]) -> Vec<(usize, u64)> {
    // For each length, the last of the part of that length that ends the
    // lowest; and the one before each in its part.
    let mut ends: Vec<usize> = vec![];
    let mut before: Vec<Option<usize>> = vec![];
    for (i, x) in list.iter().enumerate() {
        let n = ends.partition_point(|&e| list[e].1 <= x.1);
        before.push(n.checked_sub(1).map(|n| ends[n]));
        if n == ends.len() {
            ends.push(i);
        } else {
            ends[n] = i;
        }
    }
    let mut out = vec![];
    let mut next = ends.last().copied();
    while let Some(i) = next {
        out.push(list[i]);
        next = before[i];
    }
    out.reverse();
    out
}

/// What gives the places of the values of a compiled function.
pub struct Places<'a> {
    pub f: &'a Function,
    pub map: &'a FunctionMap,
    pub format: crate::dwarf::Format,
    /// The bytes of a pointer of the target.
    pub pointer: u64,
}

impl Places<'_> {
    /// The bytes of a value of type `t`.
    pub fn bytes(&self, t: ryvex_ir::Type) -> u64 {
        if t == ryvex_ir::Type::Ptr { self.pointer } else { t.bytes() as u64 }
    }

    /// The list of places of a variable of `size` bytes over its track:
    /// where the backend put the value the marks name, while it is there;
    /// its constant; the slot of the frame it is in. Only a value of the
    /// size of the variable is shown (a part of a structure is not), and the
    /// low bytes of a wider integer when the variable is one.
    pub fn list(&self, track: &Track, size: u64, integer: bool) -> Vec<(u64, u64, Vec<u8>)> {
        use crate::dwarf::{in_memory, in_pieces, in_register};
        let mut out = vec![];
        for &(from, to, what) in track {
            // A constant has its value wherever the backend put it.
            let what = match what {
                Some(DebugValue::Value(v)) if v.index() < self.f.insts.len() => self.f.debug_constant(v).or(what),
                _ => what,
            };
            match what {
                Some(DebugValue::Value(v)) => {
                    let Some(ty) = self.f.ty(v) else { continue };
                    let bytes = self.bytes(ty);
                    if bytes != size && !(integer && ty.is_int() && bytes > size) {
                        continue;
                    }
                    // Where the low bytes start in memory.
                    let low = if self.format.big_endian { (bytes - size) as i32 } else { 0 };
                    let word = |w: Word| match w {
                        Word::Reg(n) => in_register(n),
                        Word::Mem(n, offset) => in_memory(n, offset),
                    };
                    for (a, z, loc) in self.of_value(v, from, to) {
                        let expr = match loc {
                            Loc::Reg(n) => in_register(n),
                            Loc::Mem(n, offset) => in_memory(n, offset + low),
                            Loc::Pair(..) if bytes != size => continue,
                            Loc::Pair(low, high) => in_pieces(&[(word(low), size / 2), (word(high), size / 2)]),
                        };
                        out.push((a, z, expr));
                    }
                }
                Some(DebugValue::Const(t, bits)) if self.bytes(t) == size => {
                    if let Some(expr) = self.constant(t, bits) {
                        out.push((from, to, expr));
                    }
                }
                Some(DebugValue::Addr(slot)) => {
                    if let Some(slot) = self.map.slots.iter().find(|s| s.value == slot) {
                        out.push((from, to, in_slot(slot)));
                    }
                }
                _ => {}
            }
        }
        out.sort_by_key(|r| r.0);
        out
    }

    /// Where the backend put a value, over the parts of a range of code
    /// where it is there.
    pub fn of_value(&self, v: ryvex_ir::Value, from: u64, to: u64) -> Vec<(u64, u64, Loc)> {
        let mut out = vec![];
        let tails = self.phi_tails(v);
        for r in self.map.values.iter().filter(|r| r.value == v) {
            let (a, z) = ((r.from as u64).max(from), (r.to as u64).min(to));
            out.extend(without(a, z, &tails).into_iter().map(|(a, z)| (a, z, r.loc)));
        }
        out
    }

    /// For a phi: the code of the terminators of the blocks before its own
    /// (to the next block), where the backend gives its place the value of
    /// the next turn of a loop already.
    fn phi_tails(&self, v: ryvex_ir::Value) -> Vec<(u64, u64)> {
        if !matches!(self.f.inst(v), Inst::Phi(_)) {
            return vec![];
        }
        let Some(home) = self.f.block_ids().find(|&b| self.f.block(b).insts.contains(&v)) else { return vec![] };
        let mut out = vec![];
        for p in self.f.block_ids().filter(|&p| self.f.block(p).term.successors().contains(&home)) {
            let Some(at) = self.map.places.iter().find(|q| q.1 == Origin::Term(p)).map(|q| q.0) else { continue };
            let end = self
                .map
                .places
                .iter()
                .filter(|q| matches!(q.1, Origin::Block(_)) && q.0 > at)
                .map(|q| q.0)
                .min()
                .unwrap_or(self.map.size);
            out.push((at as u64, end as u64));
        }
        out
    }

    /// The expression of a constant: on the stack of the expression an
    /// integer no wider than an address, else its bytes in memory.
    pub fn constant(&self, t: ryvex_ir::Type, bits: u64) -> Option<Vec<u8>> {
        const DW_OP_CONSTU: u8 = 0x10;
        const DW_OP_STACK_VALUE: u8 = 0x9f;
        const DW_OP_IMPLICIT_VALUE: u8 = 0x9e;
        let size = self.bytes(t);
        let mut e = vec![];
        if !t.is_float() && size <= self.format.address_size as u64 {
            e.push(DW_OP_CONSTU);
            crate::dwarf::uleb(&mut e, bits);
            e.push(DW_OP_STACK_VALUE);
            return Some(e);
        }
        e.push(DW_OP_IMPLICIT_VALUE);
        crate::dwarf::uleb(&mut e, size);
        let le = bits.to_le_bytes();
        let low = &le[..size as usize];
        if self.format.big_endian {
            e.extend(low.iter().rev());
        } else {
            e.extend_from_slice(low);
        }
        Some(e)
    }
}

/// The parts of the range from `a` to `z` outside the ranges `cut`: none
/// when it is empty (a place of the value outside the part of the track).
fn without(a: u64, z: u64, cut: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut parts = if a < z { vec![(a, z)] } else { vec![] };
    for &(x, y) in cut {
        parts = parts.into_iter().flat_map(|(a, z)| [(a, z.min(x)), (a.max(y), z)]).filter(|(a, z)| a < z).collect();
    }
    parts
}

/// Where the body of a function the optimizer changed starts, after its
/// prologue and the code that receives its parameters.
pub fn body_start(f: &Function, map: &FunctionMap) -> Option<u64> {
    let received = |o: Origin| match o {
        Origin::Block(_) => true,
        Origin::Inst(v) => {
            v.index() < f.insts.len()
                && matches!(f.inst(v), Inst::Param(_) | Inst::Phi(_) | Inst::Iconst(_) | Inst::Fconst(_))
        }
        Origin::Term(_) => false,
    };
    let body = map.places.iter().find(|p| !received(p.1)).or(map.places.first()).map(|p| p.0 as u64);
    body.filter(|&at| at < map.size as u64)
}

/// The rows of the instructions of a function the optimizer changed, from
/// `body` on: each on the line it kept ([`ryvex_ir::Site`]). One that is no
/// longer among the code of its inlined call is on the line of the call,
/// and one among the code of a call that is not its own has no row, for the
/// line and the function a debugger shows to go together. Constants and
/// addresses, made anywhere, have none either. `file_of`: the file of the
/// function of each scope of the marks.
pub fn kept_rows(
    f: &Function,
    map: &FunctionMap,
    body: Option<u64>,
    tracked: &HashMap<u32, Track>,
    mut file_of: impl FnMut(u32) -> Option<u32>,
) -> Vec<Row> {
    let none = Track::new();
    let codes: Vec<&Track> = (0..=f.inlined.len() as u32)
        .map(|s| ryvex_ir::debug_var(s, ryvex_ir::DEBUG_SCOPE_MARK).and_then(|v| tracked.get(&v)).unwrap_or(&none))
        .collect();
    let parent = |s: u32| f.inlined[s as usize - 1].parent;
    let within = |s: u32, at: u64| codes[s as usize].iter().any(|&(from, to, _)| from <= at && at < to);
    // In an inlined call when in all those it is in.
    let inside = |mut s: u32, at: u64| {
        while s != 0 && within(s, at) {
            s = parent(s);
        }
        s == 0
    };
    let inst_site = |v: ryvex_ir::Value| match f.inst(v) {
        Inst::Phi(_) | Inst::Param(_) | Inst::Iconst(_) | Inst::Fconst(_) | Inst::VConst(_) => Site::NONE,
        Inst::Slot { .. } | Inst::Addr(..) | Inst::Debug(..) => Site::NONE,
        _ => f.insts[v.index()].site,
    };
    let mut out = vec![];
    for &(at, origin) in &map.places {
        let at = at as u64;
        if body.is_some_and(|b| at < b) {
            continue;
        }
        let site = match origin {
            Origin::Inst(v) if v.index() < f.insts.len() => inst_site(v),
            Origin::Term(b) if b.index() < f.blocks.len() => f.block(b).site,
            Origin::Block(b) if b.index() < f.blocks.len() => {
                f.block(b).insts.iter().map(|&v| inst_site(v)).find(|s| s.line > 0).unwrap_or(f.block(b).site)
            }
            _ => Site::NONE,
        };
        let Site { mut line, mut scope } = site;
        let mut column = 0;
        while scope != 0 && !inside(scope, at) {
            InlinedCall { line, column, .. } = f.inlined[scope as usize - 1];
            scope = parent(scope);
        }
        let deeper = |s: u32| s != scope && f.inlined[s as usize - 1].parent == scope && inside(s, at);
        if line == 0 || (1..=f.inlined.len() as u32).any(deeper) {
            continue;
        }
        if let Some(file) = file_of(scope) {
            out.push((at, ROW_LINE, file, line, column));
        }
    }
    out
}
