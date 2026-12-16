//! # windig
//!
//! A modern `dig` replacement written in Rust, designed for Windows first
//! (Linux and macOS are supported too). The crate is split into a small,
//! dependency-light DNS library and a presentation layer:
//!
//! * [`name`], [`types`], [`rdata`], [`message`] – DNS wire format
//! * [`transport`] – UDP, TCP, DNS-over-TLS and DNS-over-HTTPS
//! * [`servers`] – system resolver discovery, server specs, root hints
//! * [`query`] / [`trace`] – query engine and iterative `+trace`
//! * [`cli`] / [`output`] / [`app`] – dig-compatible CLI and colored output

#![warn(missing_docs)]

pub mod app;
pub mod cli;
pub mod error;
pub mod message;
pub mod name;
pub mod output;
pub mod platform;
pub mod query;
pub mod rdata;
pub mod servers;
pub mod style;
pub mod trace;
pub mod transport;
pub mod tsig;
pub mod types;
pub mod util;
#[cfg(windows)]
mod winnet;

/// Crate version, as reported by `windig -V`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
