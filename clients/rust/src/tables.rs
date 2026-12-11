//! The protocol's constants and the record's layouts, from the Go packages that define
//! them (`protocol`, `record`, `sandbox`, `client`).
//!
//! The generator that writes the other clients' tables (`internal/wiretables`, run by
//! `make generate`) writes them here too, as `tables.gen.rs`, included below: nothing in it
//! is copied by hand. Its Go test fails when the committed file is stale, and
//! `tests/tables.rs` compares it with the TypeScript client's generated copy, so this
//! crate's own suite fails too. What follows the include is this crate's own.

include!("tables.gen.rs");

/// The Connect codes, every one a daemon can answer with.
pub(crate) const CONNECT_CODES: [&str; 16] = UNANSWERED_CODES;
