//! The workers of RYVEX as a build sees them ([RYVEX Distributed
//! Compilation](../ryvex/dist/index.html)): machines that compile for it.
//!
//! - [`frame`]: the protocol, what a build and a worker believe of each
//!   other, the options that name the workers;
//! - [`channel`], [`crypto`]: the encrypted channel, for those that have a
//!   key;
//! - [`settings`]: what the options of a command set for the code
//!   generators, which goes with every request;
//! - [`units`]: a unit compiled whole by the first worker that is free;
//! - [`module`]: the module of a crate, for the backend of rustc.
//!
//! What a worker does with a request is in `ryvex worker` (`ryvex-cli`).

pub mod channel;
pub mod crypto;
pub mod frame;
pub mod module;
pub mod settings;
pub mod units;
