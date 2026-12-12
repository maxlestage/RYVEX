//! A build session: Cargo runs in a `target` directory that exists only for the
//! command. Before Cargo starts, RYVEX reclaims what earlier sessions left,
//! notes the state of Cargo's caches, and (with a `ttl` policy) restores the
//! `target` the store kept for the same inputs. When Cargo is done, the final
//! artifacts are copied out, the `target` is saved to the store or not, then
//! destroyed, with what the build added to Cargo's caches.

use crate::compiler::Compiler;
use crate::json;
use ryvex_cache::rust::{CargoHome, Snapshot};
use ryvex_cache::store::{self, Store};
use ryvex_cache::{Ephemeral, Home, Policy, Retention, format_size};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// No session holds a `target` longer than this: a sweep reclaims it after.
const MAX_LIFE: Duration = Duration::from_secs(24 * 3600);

pub struct Session {
    pub home: Home,
    pub policy: Policy,
    target: Option<Ephemeral>,
    cargo_home: CargoHome,
    snapshot: Option<Snapshot>,
    cache_key: Option<String>,
    pub compiler: Compiler,
    pub quiet: bool,
    started: Instant,
}

/// What a session did, for the last line of the command.
pub struct Outcome {
    pub status: ExitStatus,
    pub artifacts: Vec<PathBuf>,
}

impl Session {
    pub fn start(home: Home, policy: Policy, compiler: Compiler, quiet: bool) -> Result<Session, String> {
        let swept = ryvex_cache::sweep(&home, &policy);
        if !swept.is_empty() && !quiet {
            eprintln!(
                "     ryvex reclaimed {} left by earlier runs ({} directories, {} cache entries)",
                format_size(swept.bytes),
                swept.directories,
                swept.store_entries
            );
        }
        let target = Ephemeral::create(&home, "target", MAX_LIFE)
            .map_err(|e| format!("cannot create the target directory: {e}"))?;
        let cargo_home = CargoHome::locate();
        let snapshot = policy.purge_rust_downloads.then(|| cargo_home.snapshot());
        Ok(Session {
            home,
            policy,
            target: Some(target),
            cargo_home,
            snapshot,
            cache_key: None,
            compiler,
            quiet,
            started: Instant::now(),
        })
    }

    pub fn target_dir(&self) -> &Path {
        self.target.as_ref().expect("the target is alive during the session").path()
    }

    /// With a `ttl` policy, starts from the `target` the store kept for these
    /// inputs: the build is incremental, and the entry dies at the end of its
    /// time like any other.
    pub fn restore(&mut self, workspace: &Path, args: &[String]) {
        if !self.policy.retention.keeps() {
            return;
        }
        let key = cache_key(workspace, args, &self.compiler);
        let store = Store::open(self.home.store_dir());
        if let Some(data) = store.get(&key, &self.policy, ryvex_cache::now())
            && store::copy_tree(&data, self.target_dir()).is_ok()
            && !self.quiet
        {
            eprintln!("     ryvex restored the target kept for these sources");
        }
        self.cache_key = Some(key);
    }

    /// A Cargo command that builds in the session's `target`, with the chosen
    /// compiler.
    pub fn cargo(&self, subcommand: &str) -> Command {
        let mut cmd = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
        cmd.arg(subcommand);
        cmd.env("CARGO_TARGET_DIR", self.target_dir());
        // The incremental cache of rustc lives in the target too, and goes with it.
        self.compiler.configure(&mut cmd);
        cmd
    }

    /// Runs a command to its end, or until a stop is asked for: then the child
    /// is stopped, and the session still cleans up.
    pub fn run(&self, cmd: &mut Command) -> Result<ExitStatus, String> {
        let mut child = cmd.spawn().map_err(|e| format!("cannot start {:?}: {e}", cmd.get_program()))?;
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                return Ok(status);
            }
            if ryvex_cache::interrupt::interrupted() {
                let _ = child.kill();
                return child.wait().map_err(|e| e.to_string());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Runs `cargo build` (or another command that makes artifacts) and gives
    /// the files it produced, read from Cargo's JSON messages.
    pub fn build(&self, subcommand: &str, args: &[String]) -> Result<Outcome, String> {
        let mut cmd = self.cargo(subcommand);
        cmd.arg("--message-format=json-render-diagnostics").args(args).stdout(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("cannot start cargo: {e}"))?;
        let stdout = child.stdout.take().expect("piped");
        let reader = std::thread::spawn(move || {
            use std::io::BufRead;
            let mut artifacts = vec![];
            for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
                let Ok(msg) = json::parse(&line) else {
                    println!("{line}");
                    continue;
                };
                if msg.get("reason").and_then(json::Json::as_str) != Some("compiler-artifact") {
                    continue;
                }
                if let Some(exe) = msg.get("executable").and_then(json::Json::as_str) {
                    artifacts.push(PathBuf::from(exe));
                }
                for f in msg.get("filenames").map(json::Json::as_array).unwrap_or(&[]) {
                    if let Some(f) = f.as_str().filter(|f| is_deliverable(f)) {
                        artifacts.push(PathBuf::from(f));
                    }
                }
            }
            artifacts.sort();
            artifacts.dedup();
            artifacts
        });
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if ryvex_cache::interrupt::interrupted() {
                let _ = child.kill();
                break child.wait().map_err(|e| e.to_string())?;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let artifacts = reader.join().unwrap_or_default();
        Ok(Outcome { status, artifacts })
    }

    /// Copies files out of the `target` before it is destroyed. Gives where
    /// they went.
    pub fn deliver(&self, files: &[PathBuf], out_dir: &Path) -> Vec<PathBuf> {
        let mut out = vec![];
        let target = self.target_dir();
        for file in files {
            let Ok(rel) = file.strip_prefix(target) else { continue };
            // `debug/app`, `x86_64-unknown-linux-gnu/release/app`: the profile
            // stays in the path; `deps/` does not.
            let rel: PathBuf = rel.components().filter(|c| c.as_os_str() != "deps").collect();
            let dest = out_dir.join(rel);
            if let Some(parent) = dest.parent()
                && fs::create_dir_all(parent).is_ok()
                && store::copy_tree(file, &dest).is_ok()
            {
                out.push(dest);
            }
        }
        out
    }

    /// Ends the session: saves the `target` to the store if the policy keeps
    /// things, destroys it, removes what the build downloaded.
    pub fn finish(mut self, success: bool) {
        let mut lines = vec![];
        let target = self.target.take().expect("the target is alive until finish");
        if success && let Some(key) = &self.cache_key {
            let store = Store::open(self.home.store_dir());
            let label = format!("target {}", self.compiler.name());
            if store.put(key, target.path(), &label, &self.policy, ryvex_cache::now()).is_ok() {
                lines.push(format!("kept a copy for {}", describe_retention(self.policy.retention)));
            }
        }
        match target.destroy() {
            Ok(bytes) => lines.push(format!("target destroyed ({})", format_size(bytes))),
            Err(e) => lines.push(format!("the target could not be destroyed now ({e}): the next run reclaims it")),
        }
        if let Some(before) = &self.snapshot {
            let (count, bytes) = self.cargo_home.remove_added(before);
            if count > 0 {
                lines.push(format!("{} of Cargo downloads removed ({count} entries)", format_size(bytes)));
            }
        }
        let (_, bytes) = Store::open(self.home.store_dir()).sweep(&self.policy, ryvex_cache::now());
        if bytes > 0 {
            lines.push(format!("{} of expired cache destroyed", format_size(bytes)));
        }
        if !self.quiet {
            eprintln!("     ryvex {} · {:.1}s", lines.join(" · "), self.started.elapsed().as_secs_f64());
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // An error or a panic before `finish`: the guard of the target destroys
        // it on its own; the downloads still go.
        if let Some(before) = &self.snapshot
            && self.target.is_some()
        {
            self.cargo_home.remove_added(before);
        }
    }
}

fn describe_retention(r: Retention) -> String {
    match r {
        Retention::Ttl(d) => format!("{}s", d.as_secs()),
        Retention::Session(d) => format!("this terminal session ({}s at most)", d.as_secs()),
        Retention::Ephemeral => "this command".into(),
        Retention::Off => "nothing".into(),
    }
}

/// Files worth keeping from a build: executables are given apart; these are the
/// libraries other programs load or link.
fn is_deliverable(file: &str) -> bool {
    [".so", ".dylib", ".dll", ".a", ".lib", ".wasm"].iter().any(|ext| file.ends_with(ext))
}

/// The key of a `target` in the store: the workspace, its lock file, the
/// compiler and the arguments.
fn cache_key(workspace: &Path, args: &[String], compiler: &Compiler) -> String {
    let lock = fs::read(workspace.join("Cargo.lock")).unwrap_or_default();
    let manifest = fs::read(workspace.join("Cargo.toml")).unwrap_or_default();
    let rustc = Command::new("rustc").arg("-vV").output().map(|o| o.stdout).unwrap_or_default();
    store::key(&[
        workspace.to_string_lossy().as_bytes(),
        &lock,
        &manifest,
        &rustc,
        args.join("\u{1f}").as_bytes(),
        compiler.name().as_bytes(),
    ])
}
