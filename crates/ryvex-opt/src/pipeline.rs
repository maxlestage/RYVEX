//! Pipelines of passes chosen by name: what `-O1` and `-O2` run, written out
//! ([`Pipeline::level`]), or any other sequence of the same passes, checked
//! against their names, read from and written to text ([`Pipeline::parse`],
//! the [`Display`](std::fmt::Display) of a pipeline), and run by
//! [`crate::optimize_pipeline`].
//!
//! A pipeline is a sequence of passes, a number of `rounds` and a number of
//! `module-rounds`, and the function passes it ends with. Each stretch of
//! function passes in the sequence runs on each function, again and again
//! until nothing changes, at most `rounds` times; a module pass
//! ([`MODULE_PASSES`]) runs once on the module where it stands. The whole
//! sequence runs again until nothing changes, at most `module-rounds` times;
//! then the passes of the end (`finally`) run once each on every function,
//! and every function is compacted. `-O1` is one module round, `-O2` six of
//! them, and [`crate::lsr`] at the end, once the loops have settled, then
//! [`crate::sink`]:
//!
//! ```text
//! rounds 4
//! module-rounds 6
//! passes merge constload simplify_cfg copies memops sroa mem2reg sccp simplify_cfg
//! passes switches equals unroll fold gvn licm promote bounds fold narrow dce
//! passes thread_jumps speculate simplify_cfg rotate inline globaldce
//! finally unreachable slots tails landings ranges vectorize wide lsr addresses counts sink
//! ```
//!
//! In the text, `#` starts a comment, `passes` lines add to the sequence (the
//! names separated by spaces or commas), `finally` lines to the passes of the
//! end (function passes only), and `rounds` and `module-rounds` take a number
//! from 1 to [`MAX_ROUNDS`] (4 and 1 when absent).
//!
//! A [`Plan`] adds pipelines of their own for some functions, by name: a
//! `function NAME` line starts the pipeline of that function (`rounds` and
//! `passes` lines, function passes only), up to the next `function` line;
//! what comes before the first one is the pipeline of the module, which the
//! other functions follow. A text without `function` lines is a plan of one
//! pipeline, read as [`Pipeline::parse`] reads it:
//!
//! ```text
//! rounds 4
//! module-rounds 6
//! passes merge constload simplify_cfg copies memops sroa mem2reg sccp simplify_cfg
//! passes switches equals unroll fold gvn licm promote bounds fold narrow dce
//! passes thread_jumps speculate simplify_cfg rotate inline globaldce
//!
//! function @kernel
//! rounds 6
//! passes simplify_cfg sroa mem2reg sccp unroll fold gvn licm licm dce
//! ```
//!
//! The module passes, the module rounds and the passes of the end stay those
//! of the module: a function's pipeline names none of them. Where the
//! pipeline of the module runs a stretch of function passes, a function of
//! its own pipeline runs that pipeline instead (at each stretch, in each
//! module round; at the end of each module round when the pipeline of the
//! module has no function pass).
//! So a function's pipeline sees the code inlined into it, and the code of
//! a function inlined into others is what its own pipeline made of it, then
//! that of the function it went into. A name that no function of the module
//! has is ignored ([`Plan::missing`] tells which). The module that comes out
//! does not depend on the threads of the optimizer, as for a pipeline.

use crate::{FUNCTION_PASSES, FUNCTION_ROUNDS, Level, MODULE_ROUNDS, O1_PASSES, O2_FINALLY, O2_PASSES};
use std::collections::BTreeMap;
use std::fmt;

/// The passes on the whole module, by name: [`crate::constload`] (in the byte
/// order of the target), [`crate::inline`], `inline-always` (the calls of
/// the functions marked `alwaysinline` only, then [`crate::globaldce`] if it
/// inlined one: [`crate::inline::run_always`]), [`crate::merge`] and
/// [`crate::globaldce`].
pub const MODULE_PASSES: &[&str] = &["constload", "inline", "inline-always", "merge", "globaldce"];

/// The most `rounds` or `module-rounds` a pipeline may ask for.
pub const MAX_ROUNDS: usize = 16;

/// Every pass a pipeline may name: the function passes, then the module
/// passes.
pub fn pass_names() -> Vec<&'static str> {
    FUNCTION_PASSES.iter().map(|p| p.0).chain(MODULE_PASSES.iter().copied()).collect()
}

/// The name of a pass as the optimizer knows it, if it knows it.
pub fn known(name: &str) -> Option<&'static str> {
    pass_names().into_iter().find(|&n| n == name)
}

/// Whether a pass works on the whole module.
pub fn is_module_pass(name: &str) -> bool {
    MODULE_PASSES.contains(&name)
}

/// A sequence of passes and how many times to repeat it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pipeline {
    pub passes: Vec<&'static str>,
    /// Rounds of each stretch of function passes, on each function, at most.
    pub rounds: usize,
    /// Rounds of the whole sequence, at most.
    pub module_rounds: usize,
    /// The function passes run once each on every function at the end.
    pub finally: Vec<&'static str>,
}

impl Pipeline {
    /// A pipeline of the passes named, each checked against the passes of
    /// the optimizer, run in one round of each kind.
    pub fn new<S: AsRef<str>>(names: &[S]) -> Result<Pipeline, String> {
        let passes = names.iter().map(|n| lookup(n.as_ref())).collect::<Result<_, _>>()?;
        Ok(Pipeline { passes, rounds: 1, module_rounds: 1, finally: vec![] })
    }

    /// What a level runs, as a pipeline: [`crate::optimize_pipeline`] with it
    /// leaves a module as [`crate::optimize_for`] at that level does.
    pub fn level(level: Level) -> Pipeline {
        let names = |passes: &[crate::Pass]| passes.iter().map(|p| p.0).collect::<Vec<_>>();
        match level {
            Level::O0 => Pipeline { passes: vec![], rounds: 1, module_rounds: 1, finally: vec![] },
            Level::O1 => {
                let mut passes = vec!["inline-always", "constload"];
                passes.extend(names(O1_PASSES));
                Pipeline { passes, rounds: FUNCTION_ROUNDS, module_rounds: 1, finally: vec![] }
            }
            Level::O2 => {
                let mut passes = vec!["merge", "constload"];
                passes.extend(names(O2_PASSES));
                passes.extend(["inline", "globaldce"]);
                Pipeline { passes, rounds: FUNCTION_ROUNDS, module_rounds: MODULE_ROUNDS, finally: names(O2_FINALLY) }
            }
        }
    }

    /// Reads a pipeline from its text (see the [module](self)).
    pub fn parse(text: &str) -> Result<Pipeline, String> {
        parse_lines(text.lines().enumerate(), FUNCTION_ROUNDS, true)
    }

    /// The function passes of a level, as the pipeline of one function in a
    /// [`Plan`]: what the level runs on each function in its rounds, without
    /// the module passes (nor those of the end, which stay the module's).
    pub fn function_level(level: Level) -> Pipeline {
        let mut p = Pipeline::level(level);
        p.passes.retain(|n| !is_module_pass(n));
        p.module_rounds = 1;
        p.finally.clear();
        p
    }

    /// Whether the pipeline can be that of one function: function passes
    /// only, one module round, no passes of the end.
    pub fn check_function(&self) -> Result<(), String> {
        if let Some(name) = self.passes.iter().find(|n| is_module_pass(n)) {
            return Err(format!("{name} works on the whole module: not in the pipeline of a function"));
        }
        if self.module_rounds != 1 {
            return Err("module-rounds is for the whole module: not in the pipeline of a function".into());
        }
        if !self.finally.is_empty() {
            return Err("finally is for the whole module: not in the pipeline of a function".into());
        }
        Ok(())
    }

    /// The pipeline on one line, as a table shows it: `4x6: a b c`, and
    /// `; finally d` when it has passes of the end.
    pub fn summary(&self) -> String {
        let mut s = format!("{}x{}: {}", self.rounds, self.module_rounds, self.passes.join(" "));
        if !self.finally.is_empty() {
            s.push_str(&format!("; finally {}", self.finally.join(" ")));
        }
        s
    }

    /// The text of the pipeline as that of a function: `rounds`, then the
    /// passes, eight to a line.
    fn write_passes(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.passes.is_empty() {
            return writeln!(f, "passes");
        }
        for line in self.passes.chunks(8) {
            writeln!(f, "passes {}", line.join(" "))?;
        }
        Ok(())
    }
}

/// Reads the lines of a pipeline (numbered from 0), its `rounds` being
/// `rounds_default` when no line gives them; refuses `module-rounds` unless
/// `module`.
fn parse_lines<'a>(
    lines: impl Iterator<Item = (usize, &'a str)>,
    rounds_default: usize,
    module: bool,
) -> Result<Pipeline, String> {
    let mut p = Pipeline { passes: vec![], rounds: rounds_default, module_rounds: 1, finally: vec![] };
    let mut any = false;
    for (n, line) in lines {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = |e: String| format!("line {}: {e}", n + 1);
        let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = rest.trim();
        match word {
            "passes" => {
                for name in rest.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
                    p.passes.push(lookup(name).map_err(at)?);
                }
                any = true;
            }
            "finally" if module => {
                for name in rest.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
                    let name = lookup(name).map_err(at)?;
                    if is_module_pass(name) {
                        return Err(at(format!("{name} works on the whole module: not a pass of the end")));
                    }
                    p.finally.push(name);
                }
            }
            "rounds" => p.rounds = rounds(word, rest).map_err(at)?,
            "module-rounds" if module => p.module_rounds = rounds(word, rest).map_err(at)?,
            "module-rounds" | "finally" => {
                return Err(at(format!("{word} is for the whole module: not in the pipeline of a function")));
            }
            _ => return Err(at(format!("expected passes, rounds, module-rounds, finally or function, not {word:?}"))),
        }
    }
    if !any {
        return Err("no passes line: a pipeline names its passes (an empty `passes` line for none)".into());
    }
    Ok(p)
}

/// The pipeline of a module and pipelines of their own for some functions,
/// by name (see the [module](self)): what `ryvex ir tune` writes, and
/// [`crate::optimize_plan`] runs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Plan {
    /// The pipeline of the module: its module passes, its module rounds, and
    /// the function passes of every function not named in `functions`.
    pub module: Pipeline,
    /// The pipelines of the functions named, without the `@`: function
    /// passes only, one module round ([`Pipeline::check_function`]).
    pub functions: BTreeMap<String, Pipeline>,
}

impl From<Pipeline> for Plan {
    fn from(module: Pipeline) -> Plan {
        Plan { module, functions: BTreeMap::new() }
    }
}

impl Plan {
    /// The plan with `p` as the pipeline of the function `name` (without
    /// the `@`), in place of the one it had.
    pub fn with(&self, name: &str, p: Pipeline) -> Plan {
        let mut plan = self.clone();
        plan.functions.insert(name.to_string(), p);
        plan
    }

    /// The pipeline the function `name` follows in the rounds: its own, or
    /// the function passes of the module's.
    pub fn function(&self, name: &str) -> Pipeline {
        self.functions.get(name).cloned().unwrap_or_else(|| {
            let mut p = self.module.clone();
            p.passes.retain(|n| !is_module_pass(n));
            p.module_rounds = 1;
            p.finally.clear();
            p
        })
    }

    /// Reads a plan from its text (see the [module](self)): a text without
    /// `function` lines is read as [`Pipeline::parse`] reads it. A
    /// function's `rounds` are those of the module when it gives none.
    pub fn parse(text: &str) -> Result<Plan, String> {
        let lines: Vec<(usize, &str)> = text.lines().enumerate().collect();
        let header = |line: &str| {
            let line = line.split('#').next().unwrap_or("").trim();
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            (word == "function").then(|| rest.trim().trim_start_matches('@').to_string())
        };
        let starts: Vec<usize> = (0..lines.len()).filter(|&k| header(lines[k].1).is_some()).collect();
        let end = |k: usize| starts.iter().copied().find(|&s| s > k).unwrap_or(lines.len());
        let first = starts.first().copied().unwrap_or(lines.len());
        let module = parse_lines(lines[..first].iter().copied(), FUNCTION_ROUNDS, true)?;
        let mut functions = BTreeMap::new();
        for &s in &starts {
            let n = lines[s].0 + 1;
            let name = header(lines[s].1).unwrap_or_default();
            if name.is_empty() || name.contains(char::is_whitespace) {
                return Err(format!("line {n}: function takes the name of one function, not {:?}", name));
            }
            let p = parse_lines(lines[s + 1..end(s)].iter().copied(), module.rounds, false)
                .map_err(|e| if e.starts_with("line ") { e } else { format!("function @{name} (line {n}): {e}") })?;
            p.check_function().map_err(|e| format!("function @{name} (line {n}): {e}"))?;
            if functions.insert(name.clone(), p).is_some() {
                return Err(format!("line {n}: a second pipeline for @{name}"));
            }
        }
        Ok(Plan { module, functions })
    }

    /// The names of the plan's functions that no function of `m` has: their
    /// pipelines do nothing there.
    pub fn missing(&self, m: &ryvex_ir::Module) -> Vec<String> {
        self.functions.keys().filter(|n| m.function(n).is_none()).cloned().collect()
    }

    /// The plan on one line: the module's pipeline, then each function's,
    /// `@name 4: a b c`.
    pub fn summary(&self) -> String {
        let mut s = self.module.summary();
        for (name, p) in &self.functions {
            s.push_str(&format!("; @{name} {}: {}", p.rounds, p.passes.join(" ")));
        }
        s
    }
}

/// The text [`Plan::parse`] reads: the pipeline of the module, then each
/// function's after a `function` line, in the order of their names.
impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.module)?;
        for (name, p) in &self.functions {
            writeln!(f)?;
            writeln!(f, "function @{name}")?;
            writeln!(f, "rounds {}", p.rounds)?;
            p.write_passes(f)?;
        }
        Ok(())
    }
}

fn lookup(name: &str) -> Result<&'static str, String> {
    known(name).ok_or_else(|| format!("unknown pass {name:?} (the passes are {})", pass_names().join(", ")))
}

fn rounds(word: &str, text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(n @ 1..=MAX_ROUNDS) => Ok(n),
        _ => Err(format!("{word} takes a number from 1 to {MAX_ROUNDS}, not {text:?}")),
    }
}

/// The text [`Pipeline::parse`] reads: the rounds, then the passes, eight
/// to a line, then those of the end.
impl fmt::Display for Pipeline {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "rounds {}", self.rounds)?;
        writeln!(f, "module-rounds {}", self.module_rounds)?;
        self.write_passes(f)?;
        if !self.finally.is_empty() {
            writeln!(f, "finally {}", self.finally.join(" "))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_round_trip_through_text() {
        for level in [Level::O0, Level::O1, Level::O2] {
            let p = Pipeline::level(level);
            assert_eq!(Pipeline::parse(&p.to_string()), Ok(p.clone()), "{level:?}:\n{p}");
        }
        let o2 = Pipeline::level(Level::O2);
        assert_eq!((o2.rounds, o2.module_rounds), (4, 6));
        assert_eq!(o2.passes.first(), Some(&"merge"));
        assert_eq!(&o2.passes[o2.passes.len() - 2..], ["inline", "globaldce"]);
        let last = "unreachable slots tails landings ranges vectorize wide lsr addresses counts sink";
        assert_eq!(o2.finally.join(" "), last);
        assert!(o2.to_string().ends_with(&format!("\nfinally {last}\n")), "{o2}");
        assert_eq!(Pipeline::level(Level::O1).module_rounds, 1);
        assert!(Pipeline::level(Level::O1).finally.is_empty());
    }

    #[test]
    fn passes_of_the_end_are_function_passes_of_the_module() {
        let p = Pipeline::parse("passes fold\nfinally lsr, dce\nfinally fold\n").unwrap();
        assert_eq!((p.passes.as_slice(), p.finally.as_slice()), (&["fold"][..], &["lsr", "dce", "fold"][..]));
        assert_eq!(Pipeline::parse(&p.to_string()), Ok(p.clone()));
        assert_eq!(p.summary(), "4x1: fold; finally lsr dce fold");
        let e = Pipeline::parse("passes fold\nfinally inline\n").unwrap_err();
        assert!(e.contains("line 2") && e.contains("inline works on the whole module"), "{e}");
        let e = Plan::parse("passes fold\nfunction f\npasses fold\nfinally lsr\n").unwrap_err();
        assert!(e.contains("line 4") && e.contains("finally is for the whole module"), "{e}");
        // A function follows the passes of the end of the module, not as
        // its own.
        let plan = Plan::from(Pipeline::level(Level::O2));
        assert!(plan.function("any").finally.is_empty());
        assert!(Pipeline::function_level(Level::O2).check_function().is_ok());
        let mut own = Pipeline::function_level(Level::O2);
        own.finally.push("lsr");
        assert!(own.check_function().is_err());
    }

    #[test]
    fn parses_comments_commas_and_defaults() {
        let p = Pipeline::parse("# tuned\npasses fold, dce  sccp # trailing\n\npasses inline\n").unwrap();
        assert_eq!(p.passes, ["fold", "dce", "sccp", "inline"]);
        assert_eq!((p.rounds, p.module_rounds), (FUNCTION_ROUNDS, 1));
        let p = Pipeline::parse("module-rounds 3\nrounds 2\npasses\n").unwrap();
        assert!(p.passes.is_empty());
        assert_eq!((p.rounds, p.module_rounds), (2, 3));
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        let e = Pipeline::parse("passes fold reassociate\n").unwrap_err();
        assert!(e.contains("line 1") && e.contains("\"reassociate\"") && e.contains("gvn"), "{e}");
        assert!(Pipeline::parse("rounds 0\npasses fold\n").unwrap_err().contains("from 1 to 16"));
        assert!(Pipeline::parse("rounds 17\npasses fold\n").is_err());
        assert!(Pipeline::parse("rounds many\npasses fold\n").is_err());
        assert!(Pipeline::parse("level O2\n").unwrap_err().contains("expected passes"));
        assert!(Pipeline::parse("# nothing\nrounds 2\n").unwrap_err().contains("no passes line"));
        assert!(Pipeline::new(&["fold", "nope"]).is_err());
        assert_eq!(Pipeline::new(&["inline", "compact"]).unwrap().passes, ["inline", "compact"]);
    }

    #[test]
    fn summary_is_one_line() {
        let p = Pipeline::new(&["fold", "dce"]).unwrap();
        assert_eq!(p.summary(), "1x1: fold dce");
        assert!(is_module_pass("inline") && !is_module_pass("fold"));
        assert_eq!(pass_names().len(), FUNCTION_PASSES.len() + MODULE_PASSES.len());
    }

    #[test]
    fn plans_read_old_files_and_function_sections() {
        // A file of one pipeline is a plan without functions.
        let o2 = Pipeline::level(Level::O2);
        let plan = Plan::parse(&format!("# tuned\n{o2}")).unwrap();
        assert_eq!(plan, Plan::from(o2.clone()));
        assert_eq!(plan.to_string(), o2.to_string(), "an old file is written back as it was");

        let text = "rounds 3\nmodule-rounds 2\npasses constload sroa mem2reg fold inline\n\n\
                    function @hot # the loop\nrounds 6\npasses sroa, mem2reg unroll\npasses fold\n\
                    function cold\npasses\n";
        let plan = Plan::parse(text).unwrap();
        assert_eq!(plan.module.passes, ["constload", "sroa", "mem2reg", "fold", "inline"]);
        assert_eq!((plan.module.rounds, plan.module.module_rounds), (3, 2));
        let hot = &plan.functions["hot"];
        assert_eq!(
            (hot.passes.as_slice(), hot.rounds, hot.module_rounds),
            (&["sroa", "mem2reg", "unroll", "fold"][..], 6, 1)
        );
        // Without rounds of its own, a function has those of the module.
        assert_eq!((plan.functions["cold"].passes.len(), plan.functions["cold"].rounds), (0, 3));
        assert_eq!(Plan::parse(&plan.to_string()), Ok(plan.clone()), "{plan}");
        assert!(plan.summary().contains("; @cold 3: ; @hot 6: sroa mem2reg unroll fold"), "{}", plan.summary());
        // What a function follows: its own pipeline, else the function
        // passes of the module's.
        assert_eq!(plan.function("other").passes, ["sroa", "mem2reg", "fold"]);
        assert_eq!(plan.function("hot"), *hot);
        assert_eq!(Pipeline::function_level(Level::O2).passes.len(), O2_PASSES.len());
        let p = plan.with("other", Pipeline::new(&["dce"]).unwrap());
        assert_eq!(p.functions.len(), 3);
    }

    #[test]
    fn plans_refuse_module_work_in_a_function() {
        let base = "passes fold\n";
        let e = Plan::parse(&format!("{base}function f\npasses fold inline\n")).unwrap_err();
        assert!(e.contains("@f") && e.contains("inline works on the whole module"), "{e}");
        let e = Plan::parse(&format!("{base}function f\nmodule-rounds 2\npasses fold\n")).unwrap_err();
        assert!(e.contains("line 3") && e.contains("module-rounds is for the whole module"), "{e}");
        let e = Plan::parse(&format!("{base}function f\npasses fold\nfunction @f\npasses dce\n")).unwrap_err();
        assert!(e.contains("line 4") && e.contains("a second pipeline for @f"), "{e}");
        let e = Plan::parse(&format!("{base}function\npasses fold\n")).unwrap_err();
        assert!(e.contains("line 2") && e.contains("the name of one function"), "{e}");
        let e = Plan::parse(&format!("{base}function f\nrounds 2\n")).unwrap_err();
        assert!(e.contains("@f") && e.contains("no passes line"), "{e}");
        let e = Plan::parse("function f\npasses fold\n").unwrap_err();
        assert!(e.contains("no passes line"), "the module's pipeline comes first: {e}");
        let e = Plan::parse(&format!("{base}function f\npasses reassociate\n")).unwrap_err();
        assert!(e.contains("line 3") && e.contains("unknown pass"), "{e}");
    }
}
