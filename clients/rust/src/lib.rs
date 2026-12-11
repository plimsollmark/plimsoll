//! A Rust client for plimsoll, a sandbox service that runs code an AI wrote and states,
//! on every answer, the isolation tier it ran behind and a run record a caller can check.
//!
//! What it holds:
//!
//! - [`record`] recomputes a run record's three digests (the request's, the result's
//!   and the record's own) and makes every check the Go, Python and TypeScript clients
//!   make on one: the record version, the bounds a record states, the evidence against
//!   the answer, the software rule, the isolation floor, and a session call's chain.
//! - [`answer`] reads an error answer: its code, the daemon's not-dispatched mark (the
//!   one sign that nothing ran), a session's end, and whether the answer is bound to the
//!   request it claims to answer.
//! - [`client`] makes a Run call (and a Describe) to a daemon over plain HTTP, or with the
//!   `tls` feature over `https://` too, and returns the result only once its record checks.
//! - [`validate`] refuses, before anything is sent, a request the daemon would refuse
//!   (Go's `sandbox.Validate*`, held to Go's own verdicts by `tests/limits.rs`).
//! - [`session`] opens, calls, closes and checkpoints sessions and attaches to them,
//!   checking every call's record against the chain as it arrives, the close statement
//!   against the chain, and the record of a call that may have run without an answer.
//!
//! Built without the `tls` feature (the default), it depends on nothing outside Rust's
//! standard library: SHA-256 ([`sha256`]), JSON
//! ([`json`]) and base64 ([`base64`]) are written out here, each with its own tests. Every
//! answer is read as Go's own readers read it ([`schema`] holds the proto's fields as data
//! and checks an answer against them as protojson does), held to Go's readings of about ten
//! thousand answers by `tests/reference.rs`: this client may refuse more than Go does, never
//! accept what Go refuses, and never read a different value.

#![forbid(unsafe_code)]

pub mod answer;
pub mod base64;
pub mod client;
pub mod json;
pub mod record;
pub mod schema;
pub mod session;
pub mod sha256;
pub mod tables;
#[cfg(feature = "tls")]
pub mod tls;
pub mod validate;
pub mod wire;
