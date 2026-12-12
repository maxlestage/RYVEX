//! Pipelines of passes chosen by name: what `-O1` and `-O2` run, written out
//! ([`Pipeline::level`]), or any other sequence of the same passes, checked
//! against their names, read from and written to text ([`Pipeline::parse`],
//! the [`Display`](std::fmt::Display) of a pipeline), and run by
//! [`crate::optimize_pipeline`].
//!
//! A pipeline is a sequence of passes, a number of `rounds` and a number of
//! `module-rounds`. Each stretch of function passes in the sequence runs on
//! each function, again and again until nothing changes, at most `rounds`
//! times; a module pass ([`MODULE_PASSES`]) runs once on the module where it
//! stands. The whole sequence runs again until nothing changes, at most
//! `module-rounds` times, and every function is compacted at the end. `-O1`
//! is one module round, `-O2` six of them:
//!
//! ```text
//! rounds 4
//! module-rounds 6
//! passes constload simplify_cfg memops sroa mem2reg sccp simplify_cfg unroll
//! passes fold gvn licm fold dce simplify_cfg inline globaldce
//! ```
//!
//! In the text, `#` starts a comment, `passes` lines add to the sequence (the
//! names separated by spaces or commas), and `rounds` and `module-rounds`
//! take a number from 1 to [`MAX_ROUNDS`] (4 and 1 when absent).

use crate::{FUNCTION_PASSES, FUNCTION_ROUNDS, Level, MODULE_ROUNDS, O1_PASSES, O2_PASSES};
use std::fmt;

/// The passes on the whole module, by name: [`crate::constload`] (in the byte
/// order of the target), [`crate::inline`] and [`crate::globaldce`].
pub const MODULE_PASSES: &[&str] = &["constload", "inline", "globaldce"];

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
}

impl Pipeline {
    /// A pipeline of the passes named, each checked against the passes of
    /// the optimizer, run in one round of each kind.
    pub fn new<S: AsRef<str>>(names: &[S]) -> Result<Pipeline, String> {
        let passes = names.iter().map(|n| lookup(n.as_ref())).collect::<Result<_, _>>()?;
        Ok(Pipeline { passes, rounds: 1, module_rounds: 1 })
    }

    /// What a level runs, as a pipeline: [`crate::optimize_pipeline`] with it
    /// leaves a module as [`crate::optimize_for`] at that level does.
    pub fn level(level: Level) -> Pipeline {
        let names = |passes: &[crate::Pass]| passes.iter().map(|p| p.0).collect::<Vec<_>>();
        match level {
            Level::O0 => Pipeline { passes: vec![], rounds: 1, module_rounds: 1 },
            Level::O1 => {
                let mut passes = vec!["constload"];
                passes.extend(names(O1_PASSES));
                Pipeline { passes, rounds: FUNCTION_ROUNDS, module_rounds: 1 }
            }
            Level::O2 => {
                let mut passes = vec!["constload"];
                passes.extend(names(O2_PASSES));
                passes.extend(["inline", "globaldce"]);
                Pipeline { passes, rounds: FUNCTION_ROUNDS, module_rounds: MODULE_ROUNDS }
            }
        }
    }

    /// Reads a pipeline from its text (see the [module](self)).
    pub fn parse(text: &str) -> Result<Pipeline, String> {
        let mut p = Pipeline { passes: vec![], rounds: FUNCTION_ROUNDS, module_rounds: 1 };
        let mut any = false;
        for (n, line) in text.lines().enumerate() {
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
                "rounds" => p.rounds = rounds(word, rest).map_err(at)?,
                "module-rounds" => p.module_rounds = rounds(word, rest).map_err(at)?,
                _ => return Err(at(format!("expected passes, rounds or module-rounds, not {word:?}"))),
            }
        }
        if !any {
            return Err("no passes line: a pipeline names its passes (an empty `passes` line for none)".into());
        }
        Ok(p)
    }

    /// The pipeline on one line, as a table shows it: `4x6: a b c`.
    pub fn summary(&self) -> String {
        format!("{}x{}: {}", self.rounds, self.module_rounds, self.passes.join(" "))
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
/// to a line.
impl fmt::Display for Pipeline {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(f, "rounds {}", self.rounds)?;
        writeln!(f, "module-rounds {}", self.module_rounds)?;
        if self.passes.is_empty() {
            return writeln!(f, "passes");
        }
        for line in self.passes.chunks(8) {
            writeln!(f, "passes {}", line.join(" "))?;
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
        assert_eq!(o2.passes.first(), Some(&"constload"));
        assert_eq!(&o2.passes[o2.passes.len() - 2..], ["inline", "globaldce"]);
        assert_eq!(Pipeline::level(Level::O1).module_rounds, 1);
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
        let e = Pipeline::parse("passes fold vectorize\n").unwrap_err();
        assert!(e.contains("line 1") && e.contains("\"vectorize\"") && e.contains("gvn"), "{e}");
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
}
