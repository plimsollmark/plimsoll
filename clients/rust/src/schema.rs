//! The protobuf messages this client reads, as data: each field's number, its two names
//! (the proto name and the JSON name, both of which protojson accepts), its kind, whether it
//! repeats, and its oneof. It mirrors `proto/plimsoll/v1/sandbox.proto`, and
//! `tests/reference.rs` fails on any difference from the descriptors Go generates from it
//! (`testdata/reference.go` writes them into `testdata/reference.json`).
//!
//! [`check`] reads a JSON answer against it as protojson does (with `DiscardUnknown`, as
//! Connect's JSON codec reads a success): every field the message knows is checked, including
//! the ones this client does not use, so this client never accepts an answer Go refuses.

use crate::json::Value;
use crate::wire::{self, Malformed};

/// A field's kind, as protojson reads it.
#[derive(Debug)]
pub enum Kind {
    Int32,
    Uint32,
    Int64,
    Uint64,
    Bool,
    Str,
    Bytes,
    Double,
    Enum(&'static Enum),
    Message(&'static Message),
}

#[derive(Debug)]
pub struct Field {
    pub number: u32,
    pub name: &'static str,
    pub json: &'static str,
    pub kind: Kind,
    pub repeated: bool,
    /// The oneof the field belongs to, "" for none.
    pub oneof: &'static str,
}

#[derive(Debug)]
pub struct Message {
    pub name: &'static str,
    pub fields: &'static [Field],
}

#[derive(Debug)]
pub struct Enum {
    pub name: &'static str,
    /// The value names, by number from 0.
    pub values: &'static [&'static str],
}

const fn f(number: u32, name: &'static str, json: &'static str, kind: Kind) -> Field {
    Field { number, name, json, kind, repeated: false, oneof: "" }
}

const fn list(number: u32, name: &'static str, json: &'static str, kind: Kind) -> Field {
    Field { number, name, json, kind, repeated: true, oneof: "" }
}

const fn one(number: u32, name: &'static str, json: &'static str, kind: Kind, oneof: &'static str) -> Field {
    Field { number, name, json, kind, repeated: false, oneof }
}

// The messages and enums themselves, generated from the proto (internal/wiretables, make
// generate), so a field added to the proto cannot be missed here.
include!("schema.gen.rs");

/// Reads `v` as the message `m` the way protojson (with `DiscardUnknown`) does, and refuses
/// it where protojson refuses it: a value that is not an object; a field under both of its
/// names, or twice; two members of one oneof (a null member does not count, as protojson
/// skips it before that check); a list that is not a list or holds a null; and a value of the
/// wrong kind or out of range, by the readers in [`crate::wire`]. A field `m` does not know is
/// skipped. It also refuses an enum name `m` does not know, which protojson reads as the
/// default: this client refuses rather than read a value it cannot be sure of.
pub fn check(v: &Value, m: &'static Message) -> Result<(), Malformed> {
    let Value::Object(members) = v else {
        return Err(wire::bad(m.name, "an object", v));
    };
    let mut seen: Vec<u32> = Vec::new();
    let mut oneofs: Vec<&str> = Vec::new();
    for (key, val) in members {
        let Some(fd) = m.fields.iter().find(|f| f.json == key || f.name == key) else {
            continue;
        };
        if seen.contains(&fd.number) {
            return Err(Malformed(format!("{}.{} is given twice (as {key:?})", m.name, fd.name)));
        }
        seen.push(fd.number);
        if matches!(val, Value::Null) {
            continue;
        }
        if fd.repeated {
            let Value::Array(items) = val else {
                return Err(wire::bad(fd.json, "a list", val));
            };
            for item in items {
                value(fd, item)?;
            }
        } else {
            if !fd.oneof.is_empty() {
                if oneofs.contains(&fd.oneof) {
                    return Err(Malformed(format!("{}: two members of the oneof {} are set", m.name, fd.oneof)));
                }
                oneofs.push(fd.oneof);
            }
            value(fd, val)?;
        }
    }
    Ok(())
}

fn value(fd: &Field, v: &Value) -> Result<(), Malformed> {
    let key = fd.json;
    match &fd.kind {
        Kind::Int32 => wire::integer_of::<i32>(v, key).map(drop),
        Kind::Uint32 => wire::integer_of::<u32>(v, key).map(drop),
        Kind::Int64 => wire::integer_of::<i64>(v, key).map(drop),
        Kind::Uint64 => wire::integer_of::<u64>(v, key).map(drop),
        Kind::Bool if matches!(v, Value::Bool(_)) => Ok(()),
        Kind::Str if matches!(v, Value::String(_)) => Ok(()),
        Kind::Bool => Err(wire::bad(key, "a boolean", v)),
        Kind::Str => Err(wire::bad(key, "a string", v)),
        Kind::Bytes => wire::bytes_of(v, key).map(drop),
        Kind::Double => wire::float_of(v, key).map(drop),
        Kind::Enum(e) => wire::enum_of(v, e, key).map(drop),
        Kind::Message(m) => check(v, m),
    }
}
