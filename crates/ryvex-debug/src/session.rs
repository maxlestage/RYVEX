//! The debugger: a line-oriented command protocol over the reference
//! interpreter, for a terminal ([`crate::repl`]) or for tests.
//!
//! The interpreter runs on a thread of its own. Its trace hands every
//! instruction with a value to an [`Engine`]; when the engine stops the
//! program, the trace sends what it sees to the debugger and waits, inside the
//! trace, for the order to go on. Killing the program unwinds the thread from
//! the trace.
//!
//! The program stops only after instructions that give a value: instructions
//! without one (stores, calls of functions that return nothing), phis and
//! terminators run between two stops.

use crate::engine::{Break, Engine, Frame, Memory, Mode, Prog, Reason, Resume, Snapshot};
use crate::lines::{FunctionLines, LineMap, Place};
use ryvex_ir::analysis::{self, Cfg};
use ryvex_ir::interp::{Interpreter, Outcome};
use ryvex_ir::{Block, Function, Inst, Module, Type, Value, print};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;

pub const HELP: &str = "\
Commands:
  run [@FUNC] [ARG...]    start the program (from @main), stopping at breakpoints
  start [@FUNC] [ARG...]  start the program and stop at its first instruction
  break LOCATION          stop at LOCATION: @FUNC, @FUNC bN, @FUNC vN, bN, vN, or LINE
  watch [@FUNC] vN        stop when vN takes a new value
  delete [N]              delete breakpoint N, or all of them
  info breakpoints        list the breakpoints and watchpoints
  continue                go on to the next breakpoint
  step [N]                run one instruction (that gives a value)
  next [N]                run one instruction, over calls
  finish                  run until the selected function returns
  until bN                run until the selected function enters bN, or returns
  print [vN...|@SYM]      print values; alone, the values live at this point
  info values             print every value known in the frame
  backtrace               list the frames
  frame N, up, down       select a frame
  x ADDR [N]              dump N bytes of memory at ADDR (a number, vN or @SYM)
  list [LINE|@FUNC]       show the text around the current instruction
  kill                    stop the program
  quit                    leave
Stops happen after instructions that give a value. An empty line repeats
step, next, continue and list.
";

enum Request {
    Resume(Resume),
    Memory(u64, u64),
    Kill,
}

enum Reply {
    Stopped(Snapshot),
    Memory(Result<Vec<u8>, String>),
    Finished(Result<Outcome, String>, Snapshot),
}

/// The payload of the unwinding that kills a program.
struct Killed;

struct Running {
    tx: Sender<Request>,
    rx: Receiver<Reply>,
    handle: Option<JoinHandle<()>>,
}

enum Kind {
    Break(Break),
    Watch(usize, Value),
}

struct Point {
    id: u32,
    kind: Kind,
    what: String,
    hits: u64,
}

/// An interactive debugger on one module.
pub struct Debugger {
    prog: Arc<Prog>,
    /// For each function of the module, its lines, if the text matches it.
    lines: Vec<Option<FunctionLines>>,
    map: LineMap,
    /// Why the text does not match the module, if it does not.
    pub mismatch: Option<String>,
    source: Vec<String>,
    /// The budget of instructions of a run.
    pub fuel: u64,
    points: Vec<Point>,
    next_id: u32,
    running: Option<Running>,
    /// The state of the stopped program; after an error, the state before it.
    stopped: Option<Snapshot>,
    post_mortem: bool,
    /// The selected frame, counted from the innermost.
    selected: usize,
    shown: (usize, usize),
    list_next: Option<u32>,
    last_command: String,
    place: Option<(usize, usize, Block)>,
    live_in: HashMap<usize, Vec<Vec<Value>>>,
    quit: bool,
}

/// A value as `ryvex ir run --trace` shows it: integers signed and in
/// hexadecimal, floats as floats.
pub fn show(ty: Type, bits: u64) -> String {
    match ty {
        Type::F32 => format!("{:?}", f32::from_bits(bits as u32)),
        Type::F64 => format!("{:?}", f64::from_bits(bits)),
        _ => format!("{} ({bits:#x})", ty.sext(bits)),
    }
}

fn parse_int(s: &str) -> Option<u64> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let x = match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => s.parse::<u64>().ok()?,
    };
    Some(if neg { x.wrapping_neg() } else { x })
}

fn numbered(w: &str, prefix: char) -> Option<u32> {
    w.strip_prefix(prefix).and_then(|n| n.parse().ok())
}

impl Debugger {
    /// A debugger on a module and the text it was read from. When the text is
    /// not the one of the module (an optimized module, for one), functions
    /// that differ have no lines.
    pub fn new(module: &Module, source: &str) -> Debugger {
        let prog = Arc::new(Prog::new(module));
        let (map, mut mismatch) = match LineMap::scan(source) {
            Ok(map) => (map, None),
            Err(e) => (LineMap::default(), Some(e)),
        };
        let lines = module
            .functions
            .iter()
            .map(|f| {
                let fl = map.function(&f.name)?;
                match map.check_function(fl, f) {
                    Ok(()) => Some(fl.clone()),
                    Err(e) => {
                        mismatch.get_or_insert(e);
                        None
                    }
                }
            })
            .collect();
        Debugger {
            prog,
            lines,
            map,
            mismatch,
            source: source.lines().map(str::to_string).collect(),
            fuel: 10_000_000_000,
            points: vec![],
            next_id: 1,
            running: None,
            stopped: None,
            post_mortem: false,
            selected: 0,
            shown: (0, 0),
            list_next: None,
            last_command: String::new(),
            place: None,
            live_in: HashMap::new(),
            quit: false,
        }
    }

    /// Whether `quit` was given.
    pub fn quit_requested(&self) -> bool {
        self.quit
    }

    /// Whether a program is stopped and can go on.
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some() && !self.post_mortem
    }

    /// The frames of the stopped program, the innermost first: (function,
    /// block, current instruction).
    pub fn frames(&self) -> Vec<(String, Block, Option<Value>)> {
        let Some(s) = &self.stopped else { return vec![] };
        s.frames
            .iter()
            .rev()
            .map(|fr| (self.prog.func(fr.func).name.clone(), fr.block, current(fr, self.prog.func(fr.func))))
            .collect()
    }

    /// The value of `vN` in the selected frame, if known.
    pub fn value(&self, v: Value) -> Option<u64> {
        self.frame()?.get(v)
    }

    /// Runs one command; gives what it prints.
    pub fn command(&mut self, line: &str) -> String {
        let mut line = line.trim().to_string();
        if line.is_empty() {
            line = self.last_command.clone();
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some((&cmd, args)) = words.split_first() else { return String::new() };
        let repeatable = matches!(cmd, "s" | "step" | "n" | "next" | "c" | "continue" | "l" | "list");
        self.last_command = if repeatable { line.clone() } else { String::new() };
        let out = match self.dispatch(cmd, args) {
            Ok(s) => s,
            Err(e) => format!("{e}\n"),
        };
        if out.is_empty() || out.ends_with('\n') { out } else { out + "\n" }
    }

    fn dispatch(&mut self, cmd: &str, args: &[&str]) -> Result<String, String> {
        if !matches!(cmd, "l" | "list") {
            self.list_next = None;
        }
        match cmd {
            "help" | "h" => Ok(HELP.into()),
            "quit" | "q" | "exit" => {
                self.kill();
                self.quit = true;
                Ok(String::new())
            }
            "run" | "r" => self.run(args, false),
            "start" => self.run(args, true),
            "kill" | "k" => {
                if self.running.is_none() {
                    return Err("The program is not being run.".into());
                }
                self.kill();
                Ok("Program killed.".into())
            }
            "break" | "b" | "br" => self.add_break(args),
            "watch" => self.add_watch(args),
            "delete" | "d" => self.delete(args),
            "info" | "i" => match args.first().copied() {
                Some("breakpoints" | "b" | "break" | "watchpoints") => Ok(self.list_points()),
                Some("locals" | "live") => self.print_live(),
                Some("values" | "all") => self.print_all(),
                Some("frame" | "f") => self.frame_command(&[]),
                _ => Err("info breakpoints, info locals, info values or info frame".into()),
            },
            "breakpoints" => Ok(self.list_points()),
            "continue" | "c" => self.go(Mode::Continue, 1),
            "step" | "s" | "stepi" | "si" => {
                let n = count(args)?;
                self.go(Mode::Step, n)
            }
            "next" | "n" | "nexti" | "ni" => {
                let n = count(args)?;
                let d = self.depth()?;
                self.go(Mode::Next(d), n)
            }
            "finish" | "fin" => {
                let d = self.depth()? - self.selected;
                if d <= 1 {
                    return Err("\"finish\" not meaningful in the outermost frame.".into());
                }
                let f = self.prog.func(self.frame().expect("stopped").func).name.clone();
                let out = self.go(Mode::Finish(d), 1)?;
                Ok(format!("Run till exit from @{f}\n{out}"))
            }
            "until" | "u" | "advance" => {
                let d = self.depth()? - self.selected;
                let Some(b) = args.first().and_then(|w| numbered(w, 'b')) else {
                    return Err("until bN: which block?".into());
                };
                let f = self.prog.func(self.frame().expect("stopped").func);
                if b as usize >= f.blocks.len() {
                    return Err(format!("@{} has no b{b}", f.name));
                }
                self.go(Mode::Until(d, Block(b)), 1)
            }
            "print" | "p" | "output" => {
                if args.is_empty() {
                    return self.print_live();
                }
                if args == ["all"] {
                    return self.print_all();
                }
                self.print_values(args)
            }
            "backtrace" | "bt" | "where" => self.backtrace(),
            "frame" | "f" => self.frame_command(args),
            "up" => {
                let n = count(args)? as usize;
                self.select(self.selected + n)
            }
            "down" => {
                let n = count(args)? as usize;
                if n > self.selected {
                    return Err("Bottom (innermost) frame selected; you cannot go down.".into());
                }
                self.select(self.selected - n)
            }
            "x" => self.examine(args),
            "list" | "l" => self.list(args),
            _ => Err(format!("Undefined command: \"{cmd}\".  Try \"help\".")),
        }
    }

    // Running.

    fn resume(&self, mode: Mode, count: u64) -> Resume {
        let mut breaks = vec![];
        let mut watches = vec![];
        for p in &self.points {
            match &p.kind {
                Kind::Break(b) => breaks.push((p.id, b.clone())),
                Kind::Watch(f, v) => watches.push((p.id, *f, *v)),
            }
        }
        Resume { mode, count, breaks, watches }
    }

    fn run(&mut self, args: &[&str], stop_at_start: bool) -> Result<String, String> {
        let (entry, args) = match args.first().and_then(|a| a.strip_prefix('@')) {
            Some(name) => (name, &args[1..]),
            None => ("main", args),
        };
        let fi = *self.prog.names.get(entry).ok_or_else(|| format!("no function @{entry}"))?;
        let f = self.prog.func(fi);
        if args.len() != f.params.len() {
            return Err(format!("@{entry} takes {} arguments, given {}", f.params.len(), args.len()));
        }
        let mut values = vec![];
        for (a, &ty) in args.iter().zip(&f.params) {
            let x = match ty {
                Type::F32 => a.parse::<f32>().map(|x| x.to_bits() as u64).ok(),
                Type::F64 => a.parse::<f64>().map(f64::to_bits).ok(),
                _ => parse_int(a),
            };
            values.push(x.ok_or_else(|| format!("{a} is not a {ty}"))?);
        }
        let mut out = String::new();
        if self.running.is_some() {
            self.kill();
            out.push_str("Restarting the program.\n");
        }
        let resume = self.resume(if stop_at_start { Mode::Step } else { Mode::Continue }, 1);
        let (req_tx, req_rx) = mpsc::channel();
        let (rep_tx, rep_rx) = mpsc::channel();
        let prog = self.prog.clone();
        let fuel = self.fuel;
        // Deep recursion in the interpreter needs a large stack.
        let handle = std::thread::Builder::new()
            .name("ryvex-debug".into())
            .stack_size(512 << 20)
            .spawn(move || serve(prog, fi, values, fuel, resume, req_rx, rep_tx))
            .map_err(|e| format!("cannot start the interpreter: {e}"))?;
        self.running = Some(Running { tx: req_tx, rx: rep_rx, handle: Some(handle) });
        self.shown = (0, 0);
        self.place = None;
        out.push_str(&self.wait());
        Ok(out)
    }

    fn go(&mut self, mode: Mode, count: u64) -> Result<String, String> {
        if self.post_mortem {
            return Err("The program stopped on an error: run starts it again.".into());
        }
        if !self.is_stopped() {
            return Err("The program is not being run.".into());
        }
        let resume = self.resume(mode, count);
        let running = self.running.as_ref().expect("a stopped program runs");
        if running.tx.send(Request::Resume(resume)).is_err() {
            self.kill();
            return Err("The interpreter is gone.".into());
        }
        Ok(self.wait())
    }

    /// Waits for the program to stop or end, and tells how.
    fn wait(&mut self) -> String {
        let reply = self.running.as_ref().expect("running").rx.recv();
        self.selected = 0;
        match reply {
            Ok(Reply::Stopped(snap)) => {
                let out = self.report(&snap);
                self.stopped = Some(snap);
                self.post_mortem = false;
                out
            }
            Ok(Reply::Finished(result, snap)) => {
                let mut out = self.output(&snap);
                match result {
                    Ok(outcome) => {
                        let rest = |all: &[u8], shown: usize| {
                            String::from_utf8_lossy(&all[shown.min(all.len())..]).into_owned()
                        };
                        out.push_str(&rest(&outcome.stdout, self.shown.0));
                        out.push_str(&rest(&outcome.stderr, self.shown.1));
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        let _ = writeln!(
                            out,
                            "Program exited with code {} ({} instructions).",
                            outcome.code, outcome.steps
                        );
                        self.kill();
                    }
                    Err(e) => {
                        let _ = writeln!(out, "Program stopped on an error: {e}");
                        if let Some(fr) = snap.frames.last() {
                            out.push_str("The state is the one after the last instruction that gave a value:\n");
                            out.push_str(&self.place_text(&snap, true));
                            let f = self.prog.func(fr.func);
                            let next = match f.block(fr.block).insts.get(fr.pos) {
                                Some(&v) => {
                                    (self.func_lines(fr.func).and_then(|fl| fl.value_line(v)), print::inst_line(f, v))
                                }
                                None => (
                                    self.func_lines(fr.func).and_then(|fl| fl.term_line(fr.block)),
                                    print::term_text(&f.block(fr.block).term),
                                ),
                            };
                            let num = next.0.map_or(String::from("    "), |l| format!("{l:>4}"));
                            let _ = writeln!(out, "The error is at or after:\n{num}  {}", next.1);
                        }
                        self.stopped = Some(snap);
                        self.post_mortem = true;
                    }
                }
                out
            }
            Ok(Reply::Memory(_)) | Err(_) => {
                self.kill();
                "The interpreter stopped unexpectedly.".into()
            }
        }
    }

    /// Stops the program, if one runs.
    fn kill(&mut self) {
        if let Some(mut r) = self.running.take() {
            let _ = r.tx.send(Request::Kill);
            drop(r.tx);
            if let Some(h) = r.handle.take() {
                let _ = h.join();
            }
        }
        self.stopped = None;
        self.post_mortem = false;
        self.selected = 0;
    }

    /// The output of the program since the last stop.
    fn output(&mut self, snap: &Snapshot) -> String {
        self.shown.0 += snap.stdout.len();
        self.shown.1 += snap.stderr.len();
        let mut out = String::from_utf8_lossy(&snap.stdout).into_owned();
        out.push_str(&String::from_utf8_lossy(&snap.stderr));
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    fn report(&mut self, snap: &Snapshot) -> String {
        let mut out = self.output(snap);
        let was_lost = self.stopped.as_ref().is_some_and(|s| s.lost.is_some());
        if let (Some(why), false) = (&snap.lost, was_lost) {
            let _ = writeln!(out, "(the frames may be wrong from here: {why})");
        }
        let mut header = true;
        match &snap.reason {
            Reason::Breakpoint(id) => {
                if let Some(p) = self.points.iter_mut().find(|p| p.id == *id) {
                    p.hits += 1;
                }
                let _ = write!(out, "Breakpoint {id}, ");
            }
            Reason::Watch(hits) => {
                for (id, f, v, old, new) in hits {
                    if let Some(p) = self.points.iter_mut().find(|p| p.id == *id) {
                        p.hits += 1;
                    }
                    let func = self.prog.func(*f);
                    let ty = func.value_type(*v);
                    let old = old.map_or("<not set>".to_string(), |o| show(ty, o));
                    let _ = writeln!(out, "Watchpoint {id}: @{} {v}", func.name);
                    let _ = writeln!(out, "Old value = {old}\nNew value = {}", show(ty, *new));
                }
            }
            Reason::Step | Reason::Until | Reason::Finish(..) => {
                let top = snap.frames.last().map(|fr| (snap.frames.len(), fr.func, fr.block));
                header = top != self.place;
            }
        }
        out.push_str(&self.place_text(snap, header));
        if let Reason::Finish(f, r) = &snap.reason
            && let (Some(ty), Some(r)) = (self.prog.func(*f).ret, r)
        {
            let _ = writeln!(out, "Value returned: {}", show(ty, *r));
        }
        self.place = snap.frames.last().map(|fr| (snap.frames.len(), fr.func, fr.block));
        out
    }

    /// Where the innermost frame is: a header, then the instruction.
    fn place_text(&self, snap: &Snapshot, header: bool) -> String {
        let Some(fr) = snap.frames.last() else { return String::new() };
        let mut out = String::new();
        if header {
            let _ = writeln!(out, "{}", self.frame_title(fr));
        }
        out.push_str(&self.inst_text(fr));
        out
    }

    // Inspection.

    fn frames_of(&self) -> Result<&Snapshot, String> {
        self.stopped.as_ref().ok_or_else(|| "No stack: the program is not being run.".to_string())
    }

    fn depth(&self) -> Result<usize, String> {
        if !self.is_stopped() {
            return Err("The program is not being run.".into());
        }
        Ok(self.frames_of()?.frames.len())
    }

    fn frame(&self) -> Option<&Frame> {
        let s = self.stopped.as_ref()?;
        s.frames.iter().rev().nth(self.selected)
    }

    fn func_lines(&self, func: usize) -> Option<&FunctionLines> {
        self.lines.get(func).and_then(Option::as_ref)
    }

    /// The line of the current instruction of a frame.
    fn frame_line(&self, fr: &Frame) -> Option<u32> {
        let fl = self.func_lines(fr.func)?;
        let f = self.prog.func(fr.func);
        match current(fr, f) {
            Some(v) => fl.value_line(v),
            None => fl.label_line(fr.block),
        }
    }

    /// `@fact(5) b2, line 22`
    fn frame_title(&self, fr: &Frame) -> String {
        let f = self.prog.func(fr.func);
        let mut params = vec![];
        for &v in &f.block(f.entry()).insts {
            if let Inst::Param(_) = f.inst(v) {
                params.push(fr.get(v).map_or("?".to_string(), |x| short(f.value_type(v), x)));
            }
        }
        let mut s = format!("@{}({}) {}", f.name, params.join(", "), fr.block);
        if let Some(l) = self.frame_line(fr) {
            let _ = write!(s, ", line {l}");
        }
        s
    }

    /// `22    v4:i64 = mul v3, v2    => 120 (0x78)`
    fn inst_text(&self, fr: &Frame) -> String {
        let f = self.prog.func(fr.func);
        let Some(v) = current(fr, f) else { return format!("      {}:\n", fr.block) };
        let line = self.func_lines(fr.func).and_then(|fl| fl.value_line(v));
        let num = line.map_or(String::from("    "), |l| format!("{l:>4}"));
        let text = print::inst_line(f, v);
        let value = match (f.ty(v), fr.get(v)) {
            (Some(ty), Some(x)) if !fr.in_call => format!("  => {}", show(ty, x)),
            _ if fr.in_call => "  (in the call)".to_string(),
            _ => String::new(),
        };
        format!("{num}  {text}{value}\n")
    }

    fn select(&mut self, n: usize) -> Result<String, String> {
        let len = self.frames_of()?.frames.len();
        if n >= len {
            return Err("Initial frame selected; you cannot go up.".into());
        }
        self.selected = n;
        self.frame_command(&[])
    }

    fn frame_command(&mut self, args: &[&str]) -> Result<String, String> {
        if let Some(a) = args.first() {
            let n: usize = a.parse().map_err(|_| format!("{a} is not a frame number"))?;
            return self.select(n);
        }
        let fr = self.frame().ok_or("No stack: the program is not being run.")?;
        Ok(format!("#{}  {}\n{}", self.selected, self.frame_title(fr), self.inst_text(fr)))
    }

    fn backtrace(&self) -> Result<String, String> {
        let snap = self.frames_of()?;
        let mut out = String::new();
        for (i, fr) in snap.frames.iter().rev().enumerate() {
            let f = self.prog.func(fr.func);
            let what = current(fr, f).map_or(String::new(), |v| format!(": {}", print::inst_line(f, v)));
            let mark = if i == self.selected { "*" } else { " " };
            let _ = writeln!(out, "{mark}#{i:<3} {}{what}", self.frame_title(fr));
        }
        Ok(out)
    }

    fn value_text(&self, f: &Function, fr: &Frame, v: Value) -> String {
        match (f.ty(v), fr.get(v)) {
            (Some(ty), Some(x)) => format!("{v}:{ty} = {}", show(ty, x)),
            (Some(ty), None) => format!("{v}:{ty} = <not set>"),
            (None, _) => format!("{v} gives no value"),
        }
    }

    fn print_values(&mut self, args: &[&str]) -> Result<String, String> {
        let mut out = String::new();
        for a in args {
            if let Some(name) = a.strip_prefix('@') {
                let mem = self.static_memory();
                let addr = mem.symbols.get(name).ok_or_else(|| format!("no symbol @{name}"))?;
                let _ = writeln!(out, "@{name} = {addr:#x}");
                continue;
            }
            let fr = self.frame().ok_or("No frame: the program is not being run.")?;
            let f = self.prog.func(fr.func);
            let v = numbered(a, 'v').ok_or_else(|| format!("{a}: print vN or @SYMBOL"))?;
            if v as usize >= f.insts.len() {
                return Err(format!("@{} has no v{v}", f.name));
            }
            let _ = writeln!(out, "{}", self.value_text(f, fr, Value(v)));
        }
        Ok(out)
    }

    /// The values live after the current instruction of the selected frame,
    /// with the value it gave.
    fn print_live(&mut self) -> Result<String, String> {
        let fr = self.frame().ok_or("No frame: the program is not being run.")?.clone();
        let f = self.prog.func(fr.func);
        let live_in = self.live_in.entry(fr.func).or_insert_with(|| analysis::live_in(f, &Cfg::new(f)));
        let data = f.block(fr.block);
        let mut live: BTreeSet<Value> = BTreeSet::new();
        for s in data.term.successors() {
            live.extend(live_in[s.index()].iter().copied());
            for &v in &f.block(s).insts {
                let Inst::Phi(incoming) = f.inst(v) else { break };
                live.extend(incoming.iter().filter(|x| x.0 == fr.block).map(|x| x.1));
            }
        }
        live.extend(data.term.arg());
        let start = if fr.in_call { fr.pos + 1 } else { fr.pos };
        for &v in data.insts.get(start..).unwrap_or(&[]).iter().rev() {
            live.remove(&v);
            f.inst(v).for_each_arg(|a| {
                live.insert(a);
            });
        }
        if let (false, Some(v)) = (fr.in_call, fr.last) {
            live.insert(v);
        }
        let mut out = String::new();
        for v in live {
            if f.ty(v).is_some() {
                let _ = writeln!(out, "{}", self.value_text(f, &fr, v));
            }
        }
        if out.is_empty() {
            out.push_str("No live values.\n");
        }
        Ok(out)
    }

    fn print_all(&self) -> Result<String, String> {
        let fr = self.frame().ok_or("No frame: the program is not being run.")?;
        let f = self.prog.func(fr.func);
        let mut out = String::new();
        for (i, x) in fr.vals.iter().enumerate() {
            if x.is_some() && f.ty(Value(i as u32)).is_some() {
                let _ = writeln!(out, "{}", self.value_text(f, fr, Value(i as u32)));
            }
        }
        Ok(out)
    }

    /// The memory as the program starts: data objects and symbols.
    fn static_memory(&self) -> Memory {
        Engine::new(self.prog.clone(), 0, self.resume(Mode::Continue, 1)).memory().clone()
    }

    fn examine(&mut self, args: &[&str]) -> Result<String, String> {
        let Some(a) = args.first() else { return Err("x ADDR [N]".into()) };
        let len = match args.get(1) {
            Some(n) => {
                parse_int(n).filter(|&n| n > 0 && n <= 1 << 16).ok_or_else(|| format!("{n}: a count of bytes"))?
            }
            None => 64,
        };
        let addr = if let Some(sym) = a.strip_prefix('@') {
            let (name, off) = match sym.split_once('+') {
                Some((n, o)) => (n, parse_int(o).ok_or_else(|| format!("{o} is not a number"))?),
                None => (sym, 0),
            };
            self.static_memory().symbols.get(name).ok_or_else(|| format!("no symbol @{name}"))?.wrapping_add(off)
        } else if let Some(v) = numbered(a, 'v') {
            let fr = self.frame().ok_or("No frame: the program is not being run.")?;
            fr.get(Value(v)).ok_or_else(|| format!("v{v} is not known"))?
        } else {
            parse_int(a).ok_or_else(|| format!("{a}: an address, vN or @SYMBOL"))?
        };
        let (bytes, note) = match (&self.running, &self.stopped) {
            (Some(r), Some(snap)) => {
                r.tx.send(Request::Memory(addr, len)).map_err(|_| "The interpreter is gone.")?;
                let bytes = match r.rx.recv() {
                    Ok(Reply::Memory(m)) => m?,
                    _ => return Err("The interpreter is gone.".into()),
                };
                (bytes, snap.memory_lost.clone())
            }
            _ => {
                let mem = self.static_memory();
                if !mem.valid(addr, len) {
                    return Err(format!("Cannot access memory at address {addr:#x}"));
                }
                (mem.read(addr, len), None)
            }
        };
        let mut out = String::new();
        if let Some(why) = note {
            let _ = writeln!(out, "(the copy of the memory may be wrong: {why})");
        }
        for (i, chunk) in bytes.chunks(16).enumerate() {
            let at = addr.wrapping_add(16 * i as u64);
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let text: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
            let _ = writeln!(out, "{at:#010x}:  {:<48} {text}", hex.join(" "));
        }
        Ok(out)
    }

    fn list(&mut self, args: &[&str]) -> Result<String, String> {
        if self.source.is_empty() {
            return Err("No text.".into());
        }
        let current = self.frame().and_then(|fr| self.frame_line(fr));
        let first = match args.first() {
            Some(a) if a.starts_with('@') => {
                let fl = self.map.function(&a[1..]).ok_or_else(|| format!("no function {a}"))?;
                fl.line
            }
            Some(a) => {
                let l: u32 = line_number(a).ok_or_else(|| format!("{a}: list LINE or list @FUNC"))?;
                l.saturating_sub(5).max(1)
            }
            None => match (self.list_next, current) {
                (Some(n), _) => n,
                (None, Some(c)) => c.saturating_sub(5).max(1),
                (None, None) => 1,
            },
        };
        let last = (first + 9).min(self.source.len() as u32);
        if first > last {
            return Err(format!("Line number {first} out of range; the text has {} lines.", self.source.len()));
        }
        let mut out = String::new();
        for l in first..=last {
            let mark = if Some(l) == current { "=>" } else { "  " };
            let _ = writeln!(out, "{mark} {l:>4}  {}", self.source[l as usize - 1]);
        }
        self.list_next = Some(last + 1);
        Ok(out)
    }

    // Breakpoints.

    fn add_point(&mut self, kind: Kind, what: String) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.points.push(Point { id, kind, what, hits: 0 });
        id
    }

    /// The function a location without `@FUNC` is in: the selected frame's,
    /// or `@main`.
    fn current_func(&self) -> Result<usize, String> {
        if let Some(fr) = self.frame() {
            return Ok(fr.func);
        }
        self.prog.names.get("main").copied().ok_or_else(|| "No function selected: name one with @FUNC.".into())
    }

    fn add_break(&mut self, args: &[&str]) -> Result<String, String> {
        let (b, what) = self.location(args)?;
        let mut note = String::new();
        if let Break::Block(f, b) = b
            && !has_stop(self.prog.func(f), b)
        {
            note = format!("\n(no instruction of {b} gives a value: this breakpoint never stops)");
        }
        let id = self.add_point(Kind::Break(b), what.clone());
        Ok(format!("Breakpoint {id} at {what}{note}"))
    }

    fn add_watch(&mut self, args: &[&str]) -> Result<String, String> {
        let (fi, v) = match args {
            [f, v] if f.starts_with('@') => {
                (*self.prog.names.get(&f[1..]).ok_or_else(|| format!("no function {f}"))?, *v)
            }
            [v] => (self.current_func()?, *v),
            _ => return Err("watch [@FUNC] vN".into()),
        };
        let f = self.prog.func(fi);
        let v = numbered(v, 'v')
            .filter(|&n| (n as usize) < f.insts.len())
            .ok_or_else(|| format!("@{} has no {v}", f.name))?;
        if f.ty(Value(v)).is_none() {
            return Err(format!("v{v} gives no value"));
        }
        let what = format!("@{} v{v}", f.name);
        let id = self.add_point(Kind::Watch(fi, Value(v)), what.clone());
        Ok(format!("Watchpoint {id}: {what}"))
    }

    fn delete(&mut self, args: &[&str]) -> Result<String, String> {
        if args.is_empty() {
            self.points.clear();
            return Ok("Deleted every breakpoint.".into());
        }
        for a in args {
            let id: u32 = a.parse().map_err(|_| format!("{a} is not a breakpoint number"))?;
            let before = self.points.len();
            self.points.retain(|p| p.id != id);
            if self.points.len() == before {
                return Err(format!("No breakpoint number {id}."));
            }
        }
        Ok(String::new())
    }

    fn list_points(&self) -> String {
        if self.points.is_empty() {
            return "No breakpoints or watchpoints.\n".into();
        }
        let mut out = format!("{:<5}{:<12}{:<40}{}\n", "Num", "Type", "What", "Hits");
        for p in &self.points {
            let kind = match p.kind {
                Kind::Break(_) => "breakpoint",
                Kind::Watch(..) => "watchpoint",
            };
            let _ = writeln!(out, "{:<5}{kind:<12}{:<40}{}", p.id, p.what, p.hits);
        }
        out
    }

    /// Reads a location: `@f`, `@f bN`, `@f vN`, `bN`, `vN`, `LINE`, `FILE:LINE`.
    fn location(&self, args: &[&str]) -> Result<(Break, String), String> {
        match args {
            [] => {
                let fr = self.frame().ok_or("break LOCATION: @FUNC, @FUNC bN, @FUNC vN, bN, vN or LINE")?;
                let v = current(fr, self.prog.func(fr.func)).ok_or("No instruction here.")?;
                self.value_point(fr.func, v)
            }
            [f] if f.starts_with('@') => {
                let fi = *self.prog.names.get(&f[1..]).ok_or_else(|| format!("no function {f}"))?;
                Ok((Break::Func(fi), self.describe_func(fi)))
            }
            [f, x] if f.starts_with('@') => {
                let fi = *self.prog.names.get(&f[1..]).ok_or_else(|| format!("no function {f}"))?;
                self.in_function(fi, x)
            }
            [x] if x.starts_with('b') || x.starts_with('v') => self.in_function(self.current_func()?, x),
            [x] => {
                let line = line_number(x).ok_or_else(|| format!("{x}: not a location"))?;
                self.line_point(line)
            }
            _ => Err("break LOCATION: @FUNC, @FUNC bN, @FUNC vN, bN, vN or LINE".into()),
        }
    }

    fn in_function(&self, fi: usize, x: &str) -> Result<(Break, String), String> {
        let f = self.prog.func(fi);
        if let Some(b) = numbered(x, 'b') {
            if b as usize >= f.blocks.len() {
                return Err(format!("@{} has no b{b}", f.name));
            }
            return Ok((Break::Block(fi, Block(b)), self.describe_block(fi, Block(b))));
        }
        if let Some(v) = numbered(x, 'v') {
            if v as usize >= f.insts.len() {
                return Err(format!("@{} has no v{v}", f.name));
            }
            return self.value_point(fi, Value(v));
        }
        Err(format!("{x}: bN or vN"))
    }

    /// Where the program stops for a value: after it, or for an instruction
    /// without a value, after the next one in the block that gives one.
    fn value_point(&self, fi: usize, v: Value) -> Result<(Break, String), String> {
        let f = self.prog.func(fi);
        let Some((b, i)) = analysis::positions(f)[v.index()] else {
            return Err(format!("{v} is in no block of @{}", f.name));
        };
        if let Inst::Phi(_) = f.inst(v) {
            return Ok((Break::Block(fi, b), self.describe_block(fi, b) + &format!(" (the block of the phi {v})")));
        }
        let data = f.block(b);
        let w = data.insts[i..].iter().copied().find(|&w| f.ty(w).is_some()).ok_or_else(|| {
            format!("no instruction from {v} to the end of {b} gives a value: the program cannot stop there")
        })?;
        Ok((Break::Value(fi, w), self.describe_value(fi, b, w)))
    }

    fn line_point(&self, line: u32) -> Result<(Break, String), String> {
        let fi = self.map.function_at_line(line).ok_or_else(|| format!("line {line} is in no function"))?;
        let fl = &self.map.functions[fi];
        let fi = *self.prog.names.get(&fl.name).ok_or_else(|| format!("@{} is not in the module", fl.name))?;
        if self.func_lines(fi).is_none() {
            return Err(format!("the text of @{} does not match the module", fl.name));
        }
        // The item of the line, or the next one.
        let place = self
            .map
            .at_line(line)
            .map(|p| p.1)
            .or_else(|| fl.items.iter().find(|it| it.0 > line).map(|it| it.1))
            .ok_or_else(|| format!("nothing after line {line} in @{}", fl.name))?;
        match place {
            Place::Header => Ok((Break::Func(fi), self.describe_func(fi))),
            Place::Label(b) => Ok((Break::Block(fi, b), self.describe_block(fi, b))),
            Place::Inst(_, v) => self.value_point(fi, v),
            Place::Term(b) => Err(format!("line {line} is the terminator of {b}: the program cannot stop there")),
            Place::End => Err(format!("line {line} ends @{}", fl.name)),
        }
    }

    fn describe_func(&self, fi: usize) -> String {
        let line = self.func_lines(fi).map_or(String::new(), |fl| format!(", line {}", fl.line));
        format!("@{}{line}", self.prog.func(fi).name)
    }

    fn describe_block(&self, fi: usize, b: Block) -> String {
        let line = self.func_lines(fi).and_then(|fl| fl.label_line(b)).map_or(String::new(), |l| format!(", line {l}"));
        format!("@{} {b}{line}", self.prog.func(fi).name)
    }

    fn describe_value(&self, fi: usize, b: Block, v: Value) -> String {
        let line = self.func_lines(fi).and_then(|fl| fl.value_line(v)).map_or(String::new(), |l| format!(", line {l}"));
        format!("@{} {b} {v}{line}", self.prog.func(fi).name)
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        self.kill();
    }
}

/// The instruction a frame is at: the call it waits for, or the last one
/// that gave a value.
fn current(fr: &Frame, f: &Function) -> Option<Value> {
    if fr.in_call {
        return f.block(fr.block).insts.get(fr.pos).copied();
    }
    fr.last
}

/// Whether the program can stop in a block: one of its instructions, not a phi, gives a value.
fn has_stop(f: &Function, b: Block) -> bool {
    f.block(b).insts.iter().any(|&v| f.ty(v).is_some() && !matches!(f.inst(v), Inst::Phi(_)))
}

/// A value without its hexadecimal form, for the arguments of a frame.
fn short(ty: Type, bits: u64) -> String {
    match ty {
        Type::F32 | Type::F64 => show(ty, bits),
        _ => ty.sext(bits).to_string(),
    }
}

fn count(args: &[&str]) -> Result<u64, String> {
    match args.first() {
        Some(a) => a.parse().ok().filter(|&n| n > 0).ok_or_else(|| format!("{a} is not a count")),
        None => Ok(1),
    }
}

/// `22`, or `file.ry-ir:22`.
fn line_number(s: &str) -> Option<u32> {
    let s = s.rsplit_once(':').map_or(s, |(_, l)| l);
    s.parse().ok().filter(|&l| l > 0)
}

/// The thread of the interpreter.
fn serve(
    prog: Arc<Prog>,
    entry: usize,
    args: Vec<u64>,
    fuel: u64,
    resume: Resume,
    rx: Receiver<Request>,
    tx: Sender<Reply>,
) {
    let engine = Rc::new(RefCell::new(Engine::new(prog.clone(), entry, resume)));
    let rx = Rc::new(rx);
    let mut it = match Interpreter::new(&prog.module) {
        Ok(it) => it,
        Err(e) => {
            let snap = engine.borrow_mut().snapshot(Reason::Step);
            let _ = tx.send(Reply::Finished(Err(e.message), snap));
            return;
        }
    };
    it.fuel = fuel;
    {
        let engine = engine.clone();
        let rx = rx.clone();
        let tx = tx.clone();
        it.trace = Some(Box::new(move |f, b, v, bits, depth| {
            let mut e = engine.borrow_mut();
            e.event(f, b, v, bits, depth);
            let Some(reason) = e.should_stop() else { return };
            if tx.send(Reply::Stopped(e.snapshot(reason))).is_err() {
                drop(e);
                std::panic::resume_unwind(Box::new(Killed));
            }
            loop {
                match rx.recv() {
                    Ok(Request::Resume(r)) => {
                        e.set_resume(r);
                        return;
                    }
                    Ok(Request::Memory(addr, len)) => {
                        let _ = tx.send(Reply::Memory(read_memory(&e, addr, len)));
                    }
                    Ok(Request::Kill) | Err(_) => {
                        drop(e);
                        std::panic::resume_unwind(Box::new(Killed));
                    }
                }
            }
        }));
    }
    let name = prog.func(entry).name.clone();
    let result = it.run(&name, &args).map_err(|e| e.message);
    let failed = result.is_err();
    let snap = engine.borrow_mut().snapshot(Reason::Step);
    if tx.send(Reply::Finished(result, snap)).is_err() || !failed {
        return;
    }
    // After an error, the state before it can still be read.
    while let Ok(Request::Memory(addr, len)) = rx.recv() {
        let _ = tx.send(Reply::Memory(read_memory(&engine.borrow(), addr, len)));
    }
}

fn read_memory(e: &Engine, addr: u64, len: u64) -> Result<Vec<u8>, String> {
    let mem = e.memory();
    if !mem.valid(addr, len) {
        return Err(format!("Cannot access memory at address {addr:#x}"));
    }
    Ok(mem.read(addr, len))
}
