//! Builds that reuse what earlier builds compiled: RYVEX Build Predictor and
//! RYVEX Cache Intelligence for `ryvex ir build`, `ryvex ir predict` and
//! `ryvex cc` (whose C front-end keeps, besides, the module it makes of each
//! translation unit: see [`crate::cc`]).
//!
//! The machinery is [`ryvex_cache::incremental`], which the rustc backend
//! shares: the store, its policy, the fingerprints, the bundle of the last
//! build of each file. What is the command's own is here: the options
//! (`--cache`, `--explain`) and the distributed builds ([`crate::dist`]),
//! whose cache goes over the store.

use ryvex_cache::Policy;
use ryvex_cache::incremental::StoreCache;
pub use ryvex_cache::incremental::{Build, Incremental, Opening, predict};
use ryvex_ir::reuse::{Cache, Stage};
use std::cell::RefCell;
use std::rc::Rc;

/// The cache of a distributed build ([`crate::dist`]): the code the workers
/// return, over the store of an incremental build when there is one.
struct DistCache {
    store: Option<Rc<StoreCache>>,
    client: crate::dist::Client,
    /// The code the workers returned, by key.
    remote: RefCell<std::collections::HashMap<String, Vec<u8>>>,
}

impl Cache for DistCache {
    fn get(&self, stage: Stage, name: &str, key: &str) -> Option<Vec<u8>> {
        if stage == Stage::Code
            && let Some(bytes) = self.remote.borrow().get(key)
        {
            self.client.report.borrow_mut().used += 1;
            if let Some(store) = &self.store {
                // Compiled for this build (elsewhere), and kept for the next.
                store.compiled_elsewhere(name, key, bytes);
            }
            return Some(bytes.clone());
        }
        self.store.as_ref().and_then(|s| s.get(stage, name, key))
    }

    fn put(&self, stage: Stage, name: &str, key: &str, value: &[u8]) {
        if stage == Stage::Code {
            self.client.report.borrow_mut().here += 1;
            self.client.compiled_here(name, key, value);
        }
        if let Some(store) = &self.store {
            store.put(stage, name, key, value);
        }
    }

    fn keeps(&self, stage: Stage) -> bool {
        stage == Stage::Code || self.store.is_some()
    }

    fn wants_prefetch(&self) -> bool {
        true
    }

    fn prefetch(&self, module: &ryvex_ir::Module, backend: &str, wanted: &[(usize, String)]) {
        let mut send = vec![];
        let mut cached = 0;
        {
            let remote = self.remote.borrow();
            for (i, key) in wanted {
                let kept = remote.contains_key(key)
                    || self.store.as_ref().is_some_and(|s| s.holds(&s.full_key(Stage::Code, key)));
                if kept {
                    cached += 1;
                } else {
                    send.push((*i, key.clone()));
                }
            }
        }
        self.client.report.borrow_mut().cached += cached;
        let found = self.client.dispatch(module, backend, &send);
        self.remote.borrow_mut().extend(found);
    }
}

/// Takes `--cache POLICY` out of the arguments: the policy of this command,
/// instead of the one of `RYVEX_CACHE`.
pub fn take_policy(args: &mut Vec<String>) -> Result<Policy, String> {
    let mut policy = Policy::from_env()?;
    if let Some(i) = args.iter().position(|a| a == "--cache") {
        if i + 1 >= args.len() {
            return Err("--cache needs a policy: ephemeral, off, or a lifetime such as ttl=2h".into());
        }
        policy.retention = ryvex_cache::parse_retention(&args.remove(i + 1))?;
        args.remove(i);
    }
    Ok(policy)
}

/// Takes `--explain` out of the arguments: whether the command says what
/// it compiles again and why, then what it reused. `RYVEX_EXPLAIN=1` asks
/// it of every command (of the builds a `make` runs, say).
pub fn take_explain(args: &mut Vec<String>) -> bool {
    let given = args.iter().any(|a| a == "--explain");
    args.retain(|a| a != "--explain");
    given || ryvex_cache::incremental::explain_of_environment()
}

/// What a build of `tool` is about, for the target and level given.
pub fn build<'a>(
    tool: &'static str,
    file: &'a str,
    target: ryvex_codegen::Target,
    level: ryvex_opt::Level,
) -> Build<'a> {
    Build { tool, file, target: target.name(), level: level as u8 }
}

/// Whether the backend of a target keeps the machine code of each function
/// ([`ryvex_codegen::reuse`]): every target RYVEX generates code for, the
/// ELF targets of 64 bits and of 32 (i686, RISC-V 32, ARMv7), macOS and
/// Windows (x86-64, ARM64), and wasm32 (the body of each function, its
/// references to the module written when the module is put together).
pub fn per_function(target: ryvex_codegen::Target) -> bool {
    use ryvex_codegen::Arch;
    target.arch == Arch::Wasm32 || target.os.elf() || matches!(target.arch, Arch::X86_64 | Arch::Aarch64)
}

/// Compiles the functions on workers ([`crate::dist`]): what the cache does
/// not hold is asked from them, or sent to them, before the backend compiles
/// it, and what is compiled here is given to them at the end.
pub fn distribute(
    incremental: &mut Incremental,
    options: crate::dist::Options,
    target: ryvex_codegen::Target,
    level: ryvex_opt::Level,
) {
    let client = crate::dist::Client::new(options, target, level);
    let dist =
        Rc::new(DistCache { store: incremental.store_cache(), client, remote: RefCell::new(Default::default()) });
    let report = dist.clone();
    incremental.layer(dist, move || {
        report.client.give_back();
        report.client.print_report()
    });
}
