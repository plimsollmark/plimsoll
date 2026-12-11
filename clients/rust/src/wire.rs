//! The messages the client sends and reads, and how each is read from and written to the
//! JSON form a Connect daemon speaks (the protobuf JSON mapping of
//! `proto/plimsoll/v1/sandbox.proto`).
//!
//! Reading follows Go's `protojson` (with `DiscardUnknown`, as Connect's JSON codec reads a
//! success), the reference every other client and verifier reads an answer with. Every
//! public reader first runs [`crate::schema::check`] over the whole answer, which refuses
//! what protojson refuses (a field under both its names, two members of a oneof, a value of
//! the wrong kind or out of range, in a field this client uses or not); then the fields are
//! read by the rules below, which are protojson's: a field under its JSON name or its proto
//! name; an integer as a JSON number or a string holding one, an exponent or a fraction of
//! zeros allowed (`1e2` is 100); a float in range; bytes in base64 as [`base64::decode`]
//! reads it; an enum by its exact name or its number. Where protojson reads something this
//! client cannot be sure to read the same way (an unknown enum name, which protojson takes
//! as the default), the answer is refused instead: this client may refuse more than Go
//! does, never accept what Go refuses, and never read a different value
//! (`tests/reference.rs` holds it to Go's readings, input by input). A field this client
//! does not know is skipped, as Connect's codec skips it; a record field a newer daemon adds
//! arrives under a newer record version, which the record check refuses by number.

use std::fmt::{self, Write as _};

use crate::base64;
use crate::json::Value;
use crate::schema;

/// An answer, or a test file, that does not have the shape the protocol gives it. The
/// call may have run: this is never a sign that nothing ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed(pub String);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed answer: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

pub(crate) fn bad(field: &str, want: &str, got: &Value) -> Malformed {
    Malformed(format!("{field} is {}, not {want}", got.kind()))
}

/// The proto name of a field whose JSON name is `camel`: protojson's JSON name is the proto
/// name with each underscore dropped and the letter after it raised, so this undoes that
/// (`tests/reference.rs` checks it for every field the schema holds).
pub fn proto_name(camel: &str) -> String {
    let mut out = String::with_capacity(camel.len() + 4);
    for c in camel.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The member `key` (a JSON name) of `obj`, under that name or its proto name, None when it
/// is absent or JSON null (both mean the default). `schema::check` has already refused an
/// answer giving one field under both names.
fn member<'a>(obj: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(members) = obj else { return None };
    let snake = proto_name(key);
    members.iter().find(|(k, _)| k == key || *k == snake).map(|(_, v)| v).filter(|v| !matches!(v, Value::Null))
}

fn object<'a>(v: &'a Value, field: &str) -> Result<&'a Value, Malformed> {
    match v {
        Value::Object(_) => Ok(v),
        _ => Err(bad(field, "an object", v)),
    }
}

fn text(obj: &Value, key: &str) -> Result<String, Malformed> {
    match member(obj, key) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v) => Err(bad(key, "a string", v)),
    }
}

fn flag(obj: &Value, key: &str) -> Result<bool, Malformed> {
    match member(obj, key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(v) => Err(bad(key, "a boolean", v)),
    }
}

/// Whether `s` is exactly one JSON number, with nothing (not even a space) around it: what
/// protojson accepts inside a string for a number field. (protojson also reads "5 6" as 5;
/// this client refuses it.)
fn json_number(s: &str) -> bool {
    matches!(crate::json::parse(s), Ok(Value::Number(t)) if t.len() == s.len())
}

/// A JSON number's text as a plain decimal integer, or None when it is not an integer: Go's
/// `normalizeToIntString` over `parseNumberParts` (protobuf's `internal/encoding/json`),
/// step for step. `1e2` is "100", `1.0` and `100e-2` are "1", `1.5` and `1e400` are None.
fn integer_text(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    let neg = b.first() == Some(&b'-');
    if neg {
        i += 1;
    }
    let digits = |mut i: usize| {
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        i
    };
    let intp: &[u8] = if b.get(i) == Some(&b'0') {
        i += 1;
        &[]
    } else {
        let end = digits(i);
        let p = &b[i..end];
        i = end;
        p
    };
    let mut frac: &[u8] = &[];
    if b.get(i) == Some(&b'.') {
        let end = digits(i + 1);
        frac = &b[i + 1..end];
        i = end;
    }
    while let [rest @ .., b'0'] = frac {
        frac = rest;
    }
    let exp_text = if matches!(b.get(i), Some(b'e' | b'E')) { &s[i + 1..] } else { "" };
    if intp.is_empty() && frac.is_empty() {
        return Some("0".into());
    }
    let exp = if exp_text.is_empty() { 0 } else { i64::from(exp_text.parse::<i32>().ok()?) };
    let (ilen, flen) = (i64::try_from(intp.len()).ok()?, i64::try_from(frac.len()).ok()?);
    let mut num = String::new();
    if neg {
        num.push('-');
    }
    if exp >= 0 {
        if flen > exp || ilen + exp > 20 {
            return None;
        }
        num.push_str(std::str::from_utf8(intp).ok()?);
        num.push_str(std::str::from_utf8(frac).ok()?);
        for _ in 0..exp - flen {
            num.push('0');
        }
    } else {
        if flen > 0 {
            return None;
        }
        let index = usize::try_from(ilen + exp).ok()?;
        if intp[index..].iter().any(|&c| c != b'0') {
            return None;
        }
        num.push_str(std::str::from_utf8(&intp[..index]).ok()?);
    }
    Some(num)
}

/// An integer written in a string, in the one form every client writes and accepts: an
/// optional minus and decimal digits with no leading zero (Go's `record.UnmarshalJSON`).
/// protojson reads more (`"1.0"`, `"1e3"`, and a leading number with text after it), which
/// this client refuses.
fn whole_decimal(s: &str) -> bool {
    let d = s.strip_prefix('-').unwrap_or(s);
    !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) && (d == "0" || !d.starts_with('0'))
}

/// An integer value as protojson reads one: a JSON number, or a string holding a whole
/// decimal, whose value is a whole number in range for `T`.
pub(crate) fn integer_of<T: std::str::FromStr>(v: &Value, field: &str) -> Result<T, Malformed> {
    let s = match v {
        Value::Number(s) => s,
        Value::String(s) if whole_decimal(s) => s,
        _ => return Err(Malformed(format!("{field} is {}, not an integer", v.kind()))),
    };
    let n = integer_text(s).ok_or_else(|| Malformed(format!("{field} is {s}, not a whole number")))?;
    n.parse().map_err(|_| Malformed(format!("{field} is {s}, out of range")))
}

/// An integer field (see [`integer_of`]); absent or null is 0.
fn integer<T: std::str::FromStr + Default>(obj: &Value, key: &str) -> Result<T, Malformed> {
    member(obj, key).map_or_else(|| Ok(T::default()), |v| integer_of(v, key))
}

/// The bits of Go's `math.NaN()`, the NaN protojson reads "NaN" as. Rust's `f64::NAN` has
/// other bits, and a digest covers a float's bits.
pub(crate) const GO_NAN: u64 = 0x7ff8_0000_0000_0001;

/// A float as protojson reads one: a JSON number in range, or a string holding "NaN",
/// "Infinity", "-Infinity" or exactly one JSON number in range.
pub(crate) fn float_of(v: &Value, field: &str) -> Result<f64, Malformed> {
    let finite = |s: &str| -> Result<f64, Malformed> {
        let x: f64 = s.parse().map_err(|_| Malformed(format!("{field} is {s:?}, not a number")))?;
        // Go's ParseFloat refuses a value past the largest float, which Rust reads as infinity.
        if x.is_infinite() {
            return Err(Malformed(format!("{field} is {s}, out of range")));
        }
        Ok(x)
    };
    match v {
        Value::Number(s) => finite(s),
        Value::String(s) => match s.as_str() {
            // The NaN Go's reader returns (math.NaN()), whose bits the digests cover.
            "NaN" => Ok(f64::from_bits(GO_NAN)),
            "Infinity" => Ok(f64::INFINITY),
            "-Infinity" => Ok(f64::NEG_INFINITY),
            _ if json_number(s) => finite(s),
            _ => Err(Malformed(format!("{field} is {s:?}, not a number"))),
        },
        _ => Err(bad(field, "a number", v)),
    }
}

fn float(obj: &Value, key: &str) -> Result<f64, Malformed> {
    member(obj, key).map_or(Ok(0.0), |v| float_of(v, key))
}

pub(crate) fn bytes_of(v: &Value, field: &str) -> Result<Vec<u8>, Malformed> {
    match v {
        Value::String(s) => base64::decode(s).map_err(|why| Malformed(format!("{field} is not base64: {why}"))),
        _ => Err(bad(field, "base64 text", v)),
    }
}

fn bytes(obj: &Value, key: &str) -> Result<Vec<u8>, Malformed> {
    member(obj, key).map_or_else(|| Ok(Vec::new()), |v| bytes_of(v, key))
}

/// An enum value as protojson reads one: its exact name, or a number in range for 32 bits
/// (plimsoll's enums are open, so an unknown number is kept). An unknown name, which
/// protojson reads as the default, is refused here.
pub(crate) fn enum_of(v: &Value, e: &schema::Enum, field: &str) -> Result<i32, Malformed> {
    match v {
        Value::String(name) => e
            .values
            .iter()
            .position(|n| n == name)
            .map(|i| i32::try_from(i).expect("a short enum"))
            .ok_or_else(|| Malformed(format!("{field} is {name:?}, not a name of {}", e.name))),
        Value::Number(_) => integer_of(v, field),
        _ => Err(bad(field, "an enum name or number", v)),
    }
}

fn list<'a>(obj: &'a Value, key: &str) -> Result<&'a [Value], Malformed> {
    match member(obj, key) {
        None => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(v) => Err(bad(key, "a list", v)),
    }
}

fn texts(obj: &Value, key: &str) -> Result<Vec<String>, Malformed> {
    list(obj, key)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| bad(key, "a list of strings", v)))
        .collect()
}

fn files(obj: &Value, key: &str) -> Result<Vec<File>, Malformed> {
    list(obj, key)?
        .iter()
        .map(|f| {
            let f = object(f, key)?;
            Ok(File { path: text(f, "path")?, content: text(f, "content")? })
        })
        .collect()
}

/// A `ProjectOutcome` field, by number.
fn outcome(obj: &Value, key: &str) -> Result<i32, Malformed> {
    member(obj, key).map_or(Ok(0), |v| enum_of(v, &schema::PROJECT_OUTCOME, key))
}

/// Builds the JSON text of a string, escaped as RFC 8259 requires.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A file written into the sandbox before a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub content: String,
}

/// A caller's rule for the software that runs its code: "" for none, "exact" with one
/// identity, or "approved" with 1 to 32.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SoftwareRule {
    pub mode: String,
    pub identities: Vec<String>,
}

/// A file call's request (`FilesRun`): the scope by its number (1 work, 2 sandbox) and one
/// operation. This client sends one, digests it, and holds the answer to it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesRun {
    pub scope: i32,
    pub op: FilesOp,
}

/// The operation of a file call; paths and contents are bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FilesOp {
    #[default]
    None,
    Stat {
        path: Vec<u8>,
    },
    Read {
        path: Vec<u8>,
        offset: u64,
        max_bytes: u32,
    },
    Write {
        path: Vec<u8>,
        content: Vec<u8>,
        mode: i32,
        make_parents: bool,
    },
    List {
        path: Vec<u8>,
        recursive: bool,
        glob: Vec<u8>,
        after: Vec<u8>,
        budget_bytes: u32,
    },
    ReadMany {
        paths: Vec<Vec<u8>>,
        max_bytes_each: u32,
        budget_bytes: u32,
    },
    MakeDir {
        path: Vec<u8>,
        parents: bool,
    },
    Remove {
        path: Vec<u8>,
        dir: bool,
    },
    Rename {
        from_path: Vec<u8>,
        to_path: Vec<u8>,
        replace: bool,
    },
    Join {
        path: Vec<u8>,
        pieces: Vec<Vec<u8>>,
        mode: i32,
        make_parents: bool,
        sha256: Vec<u8>,
    },
}

impl FilesOp {
    /// The operation's word as the record names it; "" for none.
    pub fn word(&self) -> &'static str {
        match self {
            FilesOp::None => "",
            FilesOp::Stat { .. } => "stat",
            FilesOp::Read { .. } => "read",
            FilesOp::Write { .. } => "write",
            FilesOp::List { .. } => "list",
            FilesOp::ReadMany { .. } => "read_many",
            FilesOp::MakeDir { .. } => "make_dir",
            FilesOp::Remove { .. } => "remove",
            FilesOp::Rename { .. } => "rename",
            FilesOp::Join { .. } => "join",
        }
    }
}

/// One entry of a listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesEntry {
    pub path: Vec<u8>,
    pub kind: i32,
    pub size: u64,
}

/// One file of a `read_many` answer: its bytes or its error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesItem {
    pub error: i32,
    pub errno: String,
    pub content: Vec<u8>,
    pub size_at_open: u64,
}

/// The answer a file call's result carries; one at most.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FilesAnswer {
    #[default]
    None,
    Stat {
        kind: i32,
        size: u64,
        mode: u32,
    },
    Read {
        content: Vec<u8>,
        size_at_open: u64,
    },
    Write {
        written: u64,
    },
    List {
        entries: Vec<FilesEntry>,
        more: bool,
    },
    ReadMany {
        items: Vec<FilesItem>,
        more: bool,
    },
    MakeDir,
    Remove,
    Rename,
    Join {
        written: u64,
    },
}

impl FilesAnswer {
    /// The answer's operation word; "" for none.
    pub fn word(&self) -> &'static str {
        match self {
            FilesAnswer::None => "",
            FilesAnswer::Stat { .. } => "stat",
            FilesAnswer::Read { .. } => "read",
            FilesAnswer::Write { .. } => "write",
            FilesAnswer::List { .. } => "list",
            FilesAnswer::ReadMany { .. } => "read_many",
            FilesAnswer::MakeDir => "make_dir",
            FilesAnswer::Remove => "remove",
            FilesAnswer::Rename => "rename",
            FilesAnswer::Join { .. } => "join",
        }
    }
}

/// A file call's result (`FilesResult`): the outcome and the error by their numbers, the
/// errno name, and the answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesResult {
    pub outcome: i32,
    pub error: i32,
    pub errno: String,
    pub answer: FilesAnswer,
}

fn enum_field(obj: &Value, key: &str, e: &schema::Enum) -> Result<i32, Malformed> {
    member(obj, key).map_or(Ok(0), |v| enum_of(v, e, key))
}

fn byte_list(obj: &Value, key: &str) -> Result<Vec<Vec<u8>>, Malformed> {
    list(obj, key)?.iter().map(|v| bytes_of(v, key)).collect()
}

impl FilesRun {
    /// The JSON form a file call is sent as: paths and contents base64, a 64-bit number a
    /// string, an enum its name, or its number when it has none (as protojson writes it, so
    /// the JSON says what the request's digest covers; `validate` refuses such a call before
    /// sending).
    pub fn to_json(&self) -> String {
        let b = |v: &[u8]| quote(&crate::base64::encode(v));
        let name = |e: &schema::Enum, n: i32| {
            usize::try_from(n).ok().and_then(|i| e.values.get(i)).map_or_else(|| n.to_string(), |s| quote(s))
        };
        let op = match &self.op {
            FilesOp::None => String::new(),
            FilesOp::Stat { path } => format!("\"stat\":{{\"path\":{}}}", b(path)),
            FilesOp::Read { path, offset, max_bytes } => {
                format!("\"read\":{{\"path\":{},\"offset\":\"{offset}\",\"maxBytes\":{max_bytes}}}", b(path))
            }
            FilesOp::Write { path, content, mode, make_parents } => format!(
                "\"write\":{{\"path\":{},\"content\":{},\"mode\":{},\"makeParents\":{make_parents}}}",
                b(path),
                b(content),
                name(&schema::FILES_WRITE_MODE, *mode)
            ),
            FilesOp::List { path, recursive, glob, after, budget_bytes } => format!(
                "\"list\":{{\"path\":{},\"recursive\":{recursive},\"match\":{},\"after\":{},\"budgetBytes\":{budget_bytes}}}",
                b(path),
                b(glob),
                b(after)
            ),
            FilesOp::ReadMany { paths, max_bytes_each, budget_bytes } => format!(
                "\"readMany\":{{\"paths\":[{}],\"maxBytesEach\":{max_bytes_each},\"budgetBytes\":{budget_bytes}}}",
                paths.iter().map(|p| b(p)).collect::<Vec<_>>().join(",")
            ),
            FilesOp::MakeDir { path, parents } => format!("\"makeDir\":{{\"path\":{},\"parents\":{parents}}}", b(path)),
            FilesOp::Remove { path, dir } => format!("\"remove\":{{\"path\":{},\"dir\":{dir}}}", b(path)),
            FilesOp::Rename { from_path, to_path, replace } => {
                format!("\"rename\":{{\"fromPath\":{},\"toPath\":{},\"replace\":{replace}}}", b(from_path), b(to_path))
            }
            FilesOp::Join { path, pieces, mode, make_parents, sha256 } => format!(
                "\"join\":{{\"path\":{},\"pieces\":[{}],\"mode\":{},\"makeParents\":{make_parents},\"sha256\":{}}}",
                b(path),
                pieces.iter().map(|p| b(p)).collect::<Vec<_>>().join(","),
                name(&schema::FILES_WRITE_MODE, *mode),
                b(sha256)
            ),
        };
        let scope = name(&schema::FILES_SCOPE, self.scope);
        if op.is_empty() { format!("{{\"scope\":{scope}}}") } else { format!("{{\"scope\":{scope},{op}}}") }
    }

    fn read(v: &Value) -> Result<FilesRun, Malformed> {
        let f = object(v, "files")?;
        let sub = |k: &str| member(f, k).map(|x| object(x, k)).transpose();
        let op = if let Some(o) = sub("stat")? {
            FilesOp::Stat { path: bytes(o, "path")? }
        } else if let Some(o) = sub("read")? {
            FilesOp::Read { path: bytes(o, "path")?, offset: integer(o, "offset")?, max_bytes: integer(o, "maxBytes")? }
        } else if let Some(o) = sub("write")? {
            FilesOp::Write {
                path: bytes(o, "path")?,
                content: bytes(o, "content")?,
                mode: enum_field(o, "mode", &schema::FILES_WRITE_MODE)?,
                make_parents: flag(o, "makeParents")?,
            }
        } else if let Some(o) = sub("list")? {
            FilesOp::List {
                path: bytes(o, "path")?,
                recursive: flag(o, "recursive")?,
                glob: bytes(o, "match")?,
                after: bytes(o, "after")?,
                budget_bytes: integer(o, "budgetBytes")?,
            }
        } else if let Some(o) = sub("readMany")? {
            FilesOp::ReadMany {
                paths: byte_list(o, "paths")?,
                max_bytes_each: integer(o, "maxBytesEach")?,
                budget_bytes: integer(o, "budgetBytes")?,
            }
        } else if let Some(o) = sub("makeDir")? {
            FilesOp::MakeDir { path: bytes(o, "path")?, parents: flag(o, "parents")? }
        } else if let Some(o) = sub("remove")? {
            FilesOp::Remove { path: bytes(o, "path")?, dir: flag(o, "dir")? }
        } else if let Some(o) = sub("rename")? {
            FilesOp::Rename {
                from_path: bytes(o, "fromPath")?,
                to_path: bytes(o, "toPath")?,
                replace: flag(o, "replace")?,
            }
        } else if let Some(o) = sub("join")? {
            FilesOp::Join {
                path: bytes(o, "path")?,
                pieces: byte_list(o, "pieces")?,
                mode: enum_field(o, "mode", &schema::FILES_WRITE_MODE)?,
                make_parents: flag(o, "makeParents")?,
                sha256: bytes(o, "sha256")?,
            }
        } else {
            FilesOp::None
        };
        Ok(FilesRun { scope: enum_field(f, "scope", &schema::FILES_SCOPE)?, op })
    }
}

impl FilesResult {
    fn read(v: &Value) -> Result<FilesResult, Malformed> {
        let f = object(v, "files")?;
        let sub = |k: &str| member(f, k).map(|x| object(x, k)).transpose();
        let answer = if let Some(o) = sub("stat")? {
            FilesAnswer::Stat {
                kind: enum_field(o, "type", &schema::FILES_ENTRY_TYPE)?,
                size: integer(o, "size")?,
                mode: integer(o, "mode")?,
            }
        } else if let Some(o) = sub("read")? {
            FilesAnswer::Read { content: bytes(o, "content")?, size_at_open: integer(o, "sizeAtOpen")? }
        } else if let Some(o) = sub("write")? {
            FilesAnswer::Write { written: integer(o, "written")? }
        } else if let Some(o) = sub("list")? {
            let mut entries = Vec::new();
            for e in list(o, "entries")? {
                let e = object(e, "entries")?;
                entries.push(FilesEntry {
                    path: bytes(e, "path")?,
                    kind: enum_field(e, "type", &schema::FILES_ENTRY_TYPE)?,
                    size: integer(e, "size")?,
                });
            }
            FilesAnswer::List { entries, more: flag(o, "more")? }
        } else if let Some(o) = sub("readMany")? {
            let mut items = Vec::new();
            for i in list(o, "items")? {
                let i = object(i, "items")?;
                items.push(FilesItem {
                    error: enum_field(i, "error", &schema::FILES_ERROR)?,
                    errno: text(i, "errno")?,
                    content: bytes(i, "content")?,
                    size_at_open: integer(i, "sizeAtOpen")?,
                });
            }
            FilesAnswer::ReadMany { items, more: flag(o, "more")? }
        } else if sub("makeDir")?.is_some() {
            FilesAnswer::MakeDir
        } else if sub("remove")?.is_some() {
            FilesAnswer::Remove
        } else if sub("rename")?.is_some() {
            FilesAnswer::Rename
        } else if let Some(o) = sub("join")? {
            FilesAnswer::Join { written: integer(o, "written")? }
        } else {
            FilesAnswer::None
        };
        Ok(FilesResult {
            outcome: outcome(f, "outcome")?,
            error: enum_field(f, "error", &schema::FILES_ERROR)?,
            errno: text(f, "errno")?,
            answer,
        })
    }
}

/// What a request asks to run.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Payload {
    #[default]
    None,
    JavaScript {
        code: String,
        grant_profile: String,
    },
    Project {
        grant_profile: String,
        files: Vec<File>,
        steps: Vec<String>,
        artifacts: Vec<String>,
    },
    Cell {
        language: String,
        code: String,
        files: Vec<File>,
    },
    Module {
        model: String,
        end_time: f64,
        step: f64,
        rows: Vec<Vec<f64>>,
    },
    /// A file call (protocol 9): sent by [`crate::session::Session::run_files`], and read back
    /// from a stored request for its digest.
    Files(FilesRun),
}

impl Payload {
    /// The payload's kind as the record check names it; "" for none.
    pub fn kind(&self) -> &'static str {
        match self {
            Payload::None => "",
            Payload::JavaScript { .. } => "javascript",
            Payload::Project { .. } => "project",
            Payload::Cell { .. } => "cell",
            Payload::Module { .. } => "module",
            Payload::Files(_) => "files",
        }
    }
}

/// A Run request, or a session call (`session_id` set). The request digest covers the
/// same fields for both and neither the trace ID nor the session ID.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub protocol: u32,
    pub minimum_isolation: String,
    pub trace_id: String,
    pub timeout_ms: i32,
    pub software_rule: SoftwareRule,
    pub payload: Payload,
    pub session_id: Option<String>,
    /// The head a session call states (`SessionRunRequest.head`: the ownership generation,
    /// the count of calls and the last record's digest); the session fills it in, and the
    /// request digest leaves it out.
    pub head: Option<Head>,
}

impl Request {
    /// Reads a request from its JSON form; `session` reads it as a session call.
    pub fn from_json(v: &Value, session: bool) -> Result<Request, Malformed> {
        schema::check(v, if session { &schema::SESSION_RUN_REQUEST } else { &schema::RUN_REQUEST })?;
        let v = object(v, "request")?;
        let mut kinds = Vec::new();
        for k in ["javascript", "project", "cell", "module", "files"] {
            if member(v, k).is_some() {
                kinds.push(k);
            }
        }
        if kinds.len() > 1 {
            return Err(Malformed(format!("the request holds {} payloads", kinds.len())));
        }
        let payload = match kinds.first().copied() {
            None => Payload::None,
            Some("javascript") => {
                let j = object(member(v, "javascript").expect("present"), "javascript")?;
                Payload::JavaScript { code: text(j, "code")?, grant_profile: text(j, "grantProfile")? }
            }
            Some("project") => {
                let p = object(member(v, "project").expect("present"), "project")?;
                Payload::Project {
                    grant_profile: text(p, "grantProfile")?,
                    files: files(p, "files")?,
                    steps: texts(p, "steps")?,
                    artifacts: texts(p, "artifacts")?,
                }
            }
            Some("cell") => {
                let c = object(member(v, "cell").expect("present"), "cell")?;
                Payload::Cell { language: text(c, "language")?, code: text(c, "code")?, files: files(c, "files")? }
            }
            Some("files") => Payload::Files(FilesRun::read(member(v, "files").expect("present"))?),
            Some(_) => {
                if session {
                    return Err(Malformed("a session call cannot carry a module run".into()));
                }
                let m = object(member(v, "module").expect("present"), "module")?;
                let mut rows = Vec::new();
                for r in list(m, "rows")? {
                    let r = object(r, "rows")?;
                    rows.push(list(r, "values")?.iter().map(|x| float_of(x, "values")).collect::<Result<_, _>>()?);
                }
                Payload::Module {
                    model: text(m, "model")?,
                    end_time: float(m, "endTime")?,
                    step: float(m, "step")?,
                    rows,
                }
            }
        };
        let software_rule = match member(v, "softwareRule") {
            None => SoftwareRule::default(),
            Some(r) => {
                let r = object(r, "softwareRule")?;
                SoftwareRule { mode: text(r, "mode")?, identities: texts(r, "identities")? }
            }
        };
        Ok(Request {
            protocol: integer(v, "protocol")?,
            minimum_isolation: text(v, "minimumIsolation")?,
            trace_id: text(v, "traceId")?,
            timeout_ms: integer(v, "timeoutMs")?,
            software_rule,
            payload,
            session_id: if session { Some(text(v, "sessionId")?) } else { None },
            head: if session { member(v, "head").map(Head::from_json).transpose()? } else { None },
        })
    }

    /// The JSON body this request is sent as. Module runs are not sent by this client.
    pub fn to_json(&self) -> String {
        fn files_json(files: &[File]) -> String {
            let items: Vec<String> = files
                .iter()
                .map(|f| format!("{{\"path\":{},\"content\":{}}}", quote(&f.path), quote(&f.content)))
                .collect();
            format!("[{}]", items.join(","))
        }
        fn texts_json(v: &[String]) -> String {
            format!("[{}]", v.iter().map(|s| quote(s)).collect::<Vec<_>>().join(","))
        }
        let mut parts = vec![format!("\"protocol\":{}", self.protocol)];
        if let Some(id) = &self.session_id {
            parts.push(format!("\"sessionId\":{}", quote(id)));
            if let Some(head) = &self.head {
                parts.push(format!("\"head\":{}", head.to_json()));
            }
        }
        if !self.minimum_isolation.is_empty() {
            parts.push(format!("\"minimumIsolation\":{}", quote(&self.minimum_isolation)));
        }
        if !self.trace_id.is_empty() {
            parts.push(format!("\"traceId\":{}", quote(&self.trace_id)));
        }
        if self.timeout_ms != 0 {
            parts.push(format!("\"timeoutMs\":{}", self.timeout_ms));
        }
        if !self.software_rule.mode.is_empty() {
            parts.push(format!(
                "\"softwareRule\":{{\"mode\":{},\"identities\":{}}}",
                quote(&self.software_rule.mode),
                texts_json(&self.software_rule.identities)
            ));
        }
        match &self.payload {
            Payload::JavaScript { code, grant_profile } => {
                parts.push(format!(
                    "\"javascript\":{{\"code\":{},\"grantProfile\":{}}}",
                    quote(code),
                    quote(grant_profile)
                ));
            }
            Payload::Project { grant_profile, files, steps, artifacts } => parts.push(format!(
                "\"project\":{{\"grantProfile\":{},\"files\":{},\"steps\":{},\"artifacts\":{}}}",
                quote(grant_profile),
                files_json(files),
                texts_json(steps),
                texts_json(artifacts)
            )),
            Payload::Cell { language, code, files } => parts.push(format!(
                "\"cell\":{{\"language\":{},\"code\":{},\"files\":{}}}",
                quote(language),
                quote(code),
                files_json(files)
            )),
            Payload::Files(f) => parts.push(format!("\"files\":{}", f.to_json())),
            Payload::None | Payload::Module { .. } => {}
        }
        format!("{{{}}}", parts.join(","))
    }
}

/// A snippet's or a cell's output, and for a cell whether its interpreter started or ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub interpreter_started: bool,
    pub interpreter_ended: bool,
}

impl Output {
    fn from_json(v: &Value, field: &str) -> Result<Output, Malformed> {
        let v = object(v, field)?;
        Ok(Output {
            exit_code: integer(v, "exitCode")?,
            timed_out: flag(v, "timedOut")?,
            stdout: bytes(v, "stdout")?,
            stderr: bytes(v, "stderr")?,
            stdout_truncated: flag(v, "stdoutTruncated")?,
            stderr_truncated: flag(v, "stderrTruncated")?,
            interpreter_started: flag(v, "interpreterStarted")?,
            interpreter_ended: flag(v, "interpreterEnded")?,
        })
    }
}

/// One step of a project's result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub command: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// A file a project's run returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Artifact {
    pub path: String,
    pub content: Vec<u8>,
}

/// A project's result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectResult {
    pub outcome: i32,
    pub outcome_detail: String,
    pub artifacts_truncated: bool,
    pub steps: Vec<Step>,
    pub artifacts: Vec<Artifact>,
}

/// One parameter row's run of a module.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ModuleRun {
    pub status: i32,
    pub outputs: Vec<f64>,
}

/// A module run's result.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ModuleResult {
    pub outcome: i32,
    pub outcome_detail: String,
    pub width: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub runs: Vec<ModuleRun>,
}

/// What came back from a run.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum RunResult {
    #[default]
    None,
    JavaScript(Output),
    Project(ProjectResult),
    Cell(Output),
    Module(ModuleResult),
    Files(FilesResult),
}

impl RunResult {
    pub fn kind(&self) -> &'static str {
        match self {
            RunResult::None => "",
            RunResult::JavaScript(_) => "javascript",
            RunResult::Project(_) => "project",
            RunResult::Cell(_) => "cell",
            RunResult::Module(_) => "module",
            RunResult::Files(_) => "files",
        }
    }
}

/// A run's answer: the result, the evidence the daemon states beside it, and the record.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Response {
    pub sandbox: String,
    pub isolation: String,
    pub environment: String,
    pub software_identity: String,
    pub instance: String,
    pub isolation_qualification: String,
    pub warm: bool,
    pub daemon_version: String,
    pub result: RunResult,
    pub record: Option<Record>,
}

impl Response {
    pub fn from_json(v: &Value) -> Result<Response, Malformed> {
        schema::check(v, &schema::RUN_RESPONSE)?;
        Response::read(v)
    }

    fn read(v: &Value) -> Result<Response, Malformed> {
        let v = object(v, "response")?;
        let mut kinds = Vec::new();
        for k in ["javascript", "project", "cell", "module", "files"] {
            if member(v, k).is_some() {
                kinds.push(k);
            }
        }
        if kinds.len() > 1 {
            return Err(Malformed(format!("the answer holds {} results", kinds.len())));
        }
        let result = match kinds.first().copied() {
            None => RunResult::None,
            Some("javascript") => {
                RunResult::JavaScript(Output::from_json(member(v, "javascript").expect("present"), "javascript")?)
            }
            Some("cell") => RunResult::Cell(Output::from_json(member(v, "cell").expect("present"), "cell")?),
            Some("project") => {
                let p = object(member(v, "project").expect("present"), "project")?;
                let mut steps = Vec::new();
                for s in list(p, "steps")? {
                    let s = object(s, "steps")?;
                    steps.push(Step {
                        command: text(s, "command")?,
                        exit_code: integer(s, "exitCode")?,
                        timed_out: flag(s, "timedOut")?,
                        stdout: bytes(s, "stdout")?,
                        stderr: bytes(s, "stderr")?,
                        stdout_truncated: flag(s, "stdoutTruncated")?,
                        stderr_truncated: flag(s, "stderrTruncated")?,
                    });
                }
                let mut artifacts = Vec::new();
                for a in list(p, "artifacts")? {
                    let a = object(a, "artifacts")?;
                    artifacts.push(Artifact { path: text(a, "path")?, content: bytes(a, "content")? });
                }
                RunResult::Project(ProjectResult {
                    outcome: outcome(p, "outcome")?,
                    outcome_detail: text(p, "outcomeDetail")?,
                    artifacts_truncated: flag(p, "artifactsTruncated")?,
                    steps,
                    artifacts,
                })
            }
            Some("files") => RunResult::Files(FilesResult::read(member(v, "files").expect("present"))?),
            Some(_) => {
                let m = object(member(v, "module").expect("present"), "module")?;
                let mut runs = Vec::new();
                for r in list(m, "runs")? {
                    let r = object(r, "runs")?;
                    let outputs =
                        list(r, "outputs")?.iter().map(|x| float_of(x, "outputs")).collect::<Result<_, _>>()?;
                    runs.push(ModuleRun { status: integer(r, "status")?, outputs });
                }
                RunResult::Module(ModuleResult {
                    outcome: outcome(m, "outcome")?,
                    outcome_detail: text(m, "outcomeDetail")?,
                    width: integer(m, "width")?,
                    stdout: bytes(m, "stdout")?,
                    stderr: bytes(m, "stderr")?,
                    runs,
                })
            }
        };
        Ok(Response {
            sandbox: text(v, "sandbox")?,
            isolation: text(v, "isolation")?,
            environment: text(v, "environment")?,
            software_identity: text(v, "softwareIdentity")?,
            instance: text(v, "instance")?,
            isolation_qualification: text(v, "isolationQualification")?,
            warm: flag(v, "warm")?,
            daemon_version: text(v, "daemonVersion")?,
            result,
            record: member(v, "record").map(Record::read).transpose()?,
        })
    }
}

/// A run record as it arrives, unchecked. `crate::record` checks it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub version: u32,
    pub request_sha256: String,
    pub result_sha256: String,
    pub unanswered: String,
    pub provider: String,
    pub isolation: String,
    pub isolation_qualification: String,
    pub environment: String,
    pub policy: String,
    pub software_identity: String,
    pub software_rule_id: String,
    pub instance: String,
    pub warm: bool,
    pub daemon_version: String,
    pub started_unix_ms: i64,
    pub ended_unix_ms: i64,
    pub session: String,
    pub sequence: u64,
    pub previous_sha256: String,
    /// The record's own digest, as the daemon states it.
    pub sha256: String,
}

impl Record {
    pub fn from_json(v: &Value) -> Result<Record, Malformed> {
        schema::check(v, &schema::RUN_RECORD)?;
        Record::read(v)
    }

    fn read(v: &Value) -> Result<Record, Malformed> {
        let v = object(v, "record")?;
        Ok(Record {
            version: integer(v, "version")?,
            request_sha256: text(v, "requestSha256")?,
            result_sha256: text(v, "resultSha256")?,
            unanswered: text(v, "unanswered")?,
            provider: text(v, "provider")?,
            isolation: text(v, "isolation")?,
            isolation_qualification: text(v, "isolationQualification")?,
            environment: text(v, "environment")?,
            policy: text(v, "policy")?,
            software_identity: text(v, "softwareIdentity")?,
            software_rule_id: text(v, "softwareRuleId")?,
            instance: text(v, "instance")?,
            warm: flag(v, "warm")?,
            daemon_version: text(v, "daemonVersion")?,
            started_unix_ms: integer(v, "startedUnixMs")?,
            ended_unix_ms: integer(v, "endedUnixMs")?,
            session: text(v, "session")?,
            sequence: integer(v, "sequence")?,
            previous_sha256: text(v, "previousSha256")?,
            sha256: text(v, "recordSha256")?,
        })
    }
}

impl Record {
    /// The record's JSON form, as a daemon writes it (every field a record states, 64-bit
    /// integers as strings, defaults left out): for storing a record with its run.
    pub fn to_json(&self) -> String {
        let mut parts = vec![format!("\"version\":{}", self.version)];
        let mut put = |key: &str, v: &str| {
            if !v.is_empty() {
                parts.push(format!("{}:{}", quote(key), quote(v)));
            }
        };
        put("requestSha256", &self.request_sha256);
        put("resultSha256", &self.result_sha256);
        put("unanswered", &self.unanswered);
        put("provider", &self.provider);
        put("isolation", &self.isolation);
        put("isolationQualification", &self.isolation_qualification);
        put("environment", &self.environment);
        put("policy", &self.policy);
        put("softwareIdentity", &self.software_identity);
        put("softwareRuleId", &self.software_rule_id);
        put("instance", &self.instance);
        put("daemonVersion", &self.daemon_version);
        put("session", &self.session);
        put("previousSha256", &self.previous_sha256);
        put("recordSha256", &self.sha256);
        if self.warm {
            parts.push("\"warm\":true".into());
        }
        for (key, v) in [("startedUnixMs", self.started_unix_ms), ("endedUnixMs", self.ended_unix_ms)] {
            if v != 0 {
                parts.push(format!("\"{key}\":\"{v}\""));
            }
        }
        if self.sequence != 0 {
            parts.push(format!("\"sequence\":\"{}\"", self.sequence));
        }
        format!("{{{}}}", parts.join(","))
    }
}

/// A `SessionEnd` as the clients name it ("open" for none, `SESSION_END_UNSPECIFIED`): the
/// JSON mapping writes the enum's exact name and accepts its number. An unknown number is
/// "unknown"; an unknown name is refused (protojson would read it as unspecified).
fn session_end(obj: &Value, key: &str) -> Result<&'static str, Malformed> {
    use crate::tables::SESSION_END_NAMES;
    let n = member(obj, key).map_or(Ok(0), |v| enum_of(v, &schema::SESSION_END, key))?;
    Ok(usize::try_from(n).ok().and_then(|i| SESSION_END_NAMES.get(i)).copied().unwrap_or("unknown"))
}

fn software_rule(obj: &Value, key: &str) -> Result<SoftwareRule, Malformed> {
    match member(obj, key) {
        None => Ok(SoftwareRule::default()),
        Some(r) => {
            let r = object(r, key)?;
            Ok(SoftwareRule { mode: text(r, "mode")?, identities: texts(r, "identities")? })
        }
    }
}

/// What a daemon states about a session when it opens or is attached
/// (`OpenSessionResponse`). The session ID is a capability: it is never printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SessionInfo {
    pub session_id: String,
    /// The SHA-256 of the session ID, as records carry it.
    pub session: String,
    pub sandbox: String,
    pub isolation: String,
    pub expires_unix_ms: i64,
    pub idle_timeout_ms: u32,
    pub software_identity: String,
    pub isolation_qualification: String,
    pub generation: u64,
    pub minimum_isolation: String,
    pub software_rule: SoftwareRule,
    /// The absolute path of the work folder the open stated; "" when it stated none.
    pub work_dir: String,
    /// The scopes (1 work, 2 sandbox) the session takes file calls in; none when it takes none.
    pub file_scopes: Vec<i32>,
    /// The streak at which the daemon gives the repeat hint to this session, 0 for none.
    pub repeat_hint_after: u32,
}

impl fmt::Debug for SessionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionInfo")
            .field("session", &self.session)
            .field("sandbox", &self.sandbox)
            .field("isolation", &self.isolation)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SessionInfo {
    pub fn from_json(v: &Value) -> Result<SessionInfo, Malformed> {
        schema::check(v, &schema::OPEN_SESSION_RESPONSE)?;
        SessionInfo::read(v)
    }

    fn read(v: &Value) -> Result<SessionInfo, Malformed> {
        let v = object(v, "session")?;
        Ok(SessionInfo {
            session_id: text(v, "sessionId")?,
            session: text(v, "session")?,
            sandbox: text(v, "sandbox")?,
            isolation: text(v, "isolation")?,
            expires_unix_ms: integer(v, "expiresUnixMs")?,
            idle_timeout_ms: integer(v, "idleTimeoutMs")?,
            software_identity: text(v, "softwareIdentity")?,
            isolation_qualification: text(v, "isolationQualification")?,
            generation: integer(v, "generation")?,
            minimum_isolation: text(v, "minimumIsolation")?,
            software_rule: software_rule(v, "softwareRule")?,
            work_dir: text(v, "workDir")?,
            file_scopes: list(v, "fileScopes")?
                .iter()
                .map(|s| enum_of(s, &schema::FILES_SCOPE, "fileScopes"))
                .collect::<Result<_, _>>()?,
            repeat_hint_after: integer(v, "repeatHintAfter")?,
        })
    }
}

/// A session's public chain head (`SessionCheckpoint` on the wire).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub generation: u64,
    pub calls: u64,
    pub last_record_sha256: String,
}

impl Head {
    fn from_json(v: &Value) -> Result<Head, Malformed> {
        let v = object(v, "checkpoint")?;
        Ok(Head {
            generation: integer(v, "generation")?,
            calls: integer(v, "calls")?,
            last_record_sha256: text(v, "lastRecordSha256")?,
        })
    }

    /// The JSON form an attach request sends, 64-bit numbers as strings.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"generation\":\"{}\",\"calls\":\"{}\",\"lastRecordSha256\":{}}}",
            self.generation,
            self.calls,
            quote(&self.last_record_sha256)
        )
    }
}

/// The answer to an attach (`AttachSessionResponse`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AttachAnswer {
    pub info: Option<SessionInfo>,
    pub head: Option<Head>,
    pub lost_record: Option<Record>,
    /// The lost call's answer, when the daemon kept it (`lost_answer`), unchecked.
    pub lost_answer: Option<Response>,
}

impl AttachAnswer {
    pub fn from_json(v: &Value) -> Result<AttachAnswer, Malformed> {
        schema::check(v, &schema::ATTACH_SESSION_RESPONSE)?;
        let v = object(v, "attach answer")?;
        Ok(AttachAnswer {
            info: member(v, "sessionInfo").map(SessionInfo::read).transpose()?,
            head: member(v, "checkpoint").map(Head::from_json).transpose()?,
            lost_record: member(v, "lostRecord").map(Record::read).transpose()?,
            lost_answer: member(v, "lostAnswer").map(Response::read).transpose()?,
        })
    }
}

/// The answer to a session call (`SessionRunResponse`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionRunAnswer {
    pub run: Option<Response>,
    /// Why the session ended during or after the call, "open" while it goes on.
    pub ended: &'static str,
    pub end_detail: String,
    /// The repeat hint the answer carried, unchecked.
    pub repeat_hint: Option<RepeatHint>,
}

/// The session made the same call, with the same result, `count` times in a row, and the
/// daemon's threshold was `after` (`RepeatHint` on the wire). It claims nothing about whether
/// the caller is stuck: a poll may repeat legitimately. Digests and counts only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepeatHint {
    pub count: u32,
    pub after: u32,
    /// The request digest every call of the streak shares.
    pub request_sha256: String,
    /// The result digest every call of the streak shares.
    pub result_sha256: String,
}

impl RepeatHint {
    fn read(v: &Value) -> Result<RepeatHint, Malformed> {
        let v = object(v, "repeat hint")?;
        Ok(RepeatHint {
            count: integer(v, "count")?,
            after: integer(v, "after")?,
            request_sha256: text(v, "requestSha256")?,
            result_sha256: text(v, "resultSha256")?,
        })
    }
}

impl SessionRunAnswer {
    pub fn from_json(v: &Value) -> Result<SessionRunAnswer, Malformed> {
        schema::check(v, &schema::SESSION_RUN_RESPONSE)?;
        let v = object(v, "session call answer")?;
        Ok(SessionRunAnswer {
            run: member(v, "run").map(Response::read).transpose()?,
            ended: session_end(v, "ended")?,
            end_detail: text(v, "endDetail")?,
            repeat_hint: member(v, "repeatHint").map(RepeatHint::read).transpose()?,
        })
    }
}

/// The answer to a close (`CloseSessionResponse`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloseAnswer {
    pub session: String,
    pub calls: u64,
    pub last_record_sha256: String,
    pub ended: &'static str,
}

impl CloseAnswer {
    pub fn from_json(v: &Value) -> Result<CloseAnswer, Malformed> {
        schema::check(v, &schema::CLOSE_SESSION_RESPONSE)?;
        let v = object(v, "close answer")?;
        Ok(CloseAnswer {
            session: text(v, "session")?,
            calls: integer(v, "calls")?,
            last_record_sha256: text(v, "lastRecordSha256")?,
            ended: session_end(v, "ended")?,
        })
    }
}

/// Where one kind of payload runs, as `Describe` states it (`PayloadEnvironment`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Environment {
    pub identity: String,
    pub max_timeout_ms: u32,
    pub software_identity: String,
    pub languages: Vec<String>,
}

impl Environment {
    fn read(obj: &Value, key: &str) -> Result<Environment, Malformed> {
        let Some(v) = member(obj, key) else { return Ok(Environment::default()) };
        let v = object(v, key)?;
        Ok(Environment {
            identity: text(v, "identity")?,
            max_timeout_ms: integer(v, "maxTimeoutMs")?,
            software_identity: text(v, "softwareIdentity")?,
            languages: texts(v, "languages")?,
        })
    }
}

/// What a daemon says it offers (`DescribeResponse`), less the resource envelope. Its tier
/// is the provider's configuration and startup evidence, never runtime attestation, and a
/// tier stated here is not a record: every run's own record is what is checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Describe {
    pub protocol: u32,
    pub sandbox: String,
    pub isolation: String,
    pub isolation_qualification: String,
    pub policy: String,
    pub supports_project: bool,
    pub supports_javascript_grants: bool,
    pub supports_project_grants: bool,
    pub supports_module: bool,
    pub supports_sessions: bool,
    pub session_lifetime_ms: u32,
    pub session_idle_timeout_ms: u32,
    pub max_sessions_per_caller: u32,
    pub max_sessions_per_owner: u32,
    pub session_pool: u32,
    pub javascript_environment: Environment,
    pub project_environment: Environment,
    pub module_environment: Environment,
    pub session_environment: Environment,
}

impl Describe {
    pub fn from_json(v: &Value) -> Result<Describe, Malformed> {
        schema::check(v, &schema::DESCRIBE_RESPONSE)?;
        let v = object(v, "describe answer")?;
        Ok(Describe {
            protocol: integer(v, "protocol")?,
            sandbox: text(v, "sandbox")?,
            isolation: text(v, "isolation")?,
            isolation_qualification: text(v, "isolationQualification")?,
            policy: text(v, "policy")?,
            supports_project: flag(v, "supportsProject")?,
            supports_javascript_grants: flag(v, "supportsJavascriptGrants")?,
            supports_project_grants: flag(v, "supportsProjectGrants")?,
            supports_module: flag(v, "supportsModule")?,
            supports_sessions: flag(v, "supportsSessions")?,
            session_lifetime_ms: integer(v, "sessionLifetimeMs")?,
            session_idle_timeout_ms: integer(v, "sessionIdleTimeoutMs")?,
            max_sessions_per_caller: integer(v, "maxSessionsPerCaller")?,
            max_sessions_per_owner: integer(v, "maxSessionsPerOwner")?,
            session_pool: integer(v, "sessionPool")?,
            javascript_environment: Environment::read(v, "javascriptEnvironment")?,
            project_environment: Environment::read(v, "projectEnvironment")?,
            module_environment: Environment::read(v, "moduleEnvironment")?,
            session_environment: Environment::read(v, "sessionEnvironment")?,
        })
    }
}
