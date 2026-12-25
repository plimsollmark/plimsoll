//! How an error answer is read: its Connect code, whether the daemon marked it as
//! refused before anything ran (and why), whether it says the session ended, and whether
//! it is bound to this request at all. Ported from the TypeScript client's
//! `errorFromWire` (`clients/typescript/src/errors.ts`) and the Go client's `settle`
//! (`client/answer.go`); `protocol/testdata/answers.json` is the shared test of it.
//!
//! The one distinction that matters for a retry: an error with a not-dispatched mark
//! means no code ran; an error without one means the call may have run.

use crate::base64;
use crate::json::Value;
use crate::tables::{CAPACITY_LIMIT_NAMES, CHECKPOINT_MISMATCH_TEXT, CONNECT_CODES, REFUSAL_NAMES, SESSION_END_NAMES};
use crate::wire::Record;

/// What a caller is told about a failed call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallError {
    /// The Connect code, in Connect's spelling (`resource_exhausted`, `data_loss`, ...).
    pub code: String,
    pub message: String,
    /// The reason nothing ran, when the daemon said so on an answer bound to this request;
    /// "unknown" for a reason this client cannot name. None means the call may have run.
    pub not_dispatched: Option<String>,
    /// The reason the session ended, when the answer says it did.
    pub session_ended: Option<String>,
    /// The answer did not carry this request's ID back, so nothing it says is believed.
    pub answer_not_bound: bool,
    /// The record a session call's error carries when the call may have run (the
    /// `UnansweredCall` detail), as it came off the wire, unchecked; the session checks it
    /// against the call and its chain. None on a refusal marked not dispatched.
    pub unanswered: Option<Box<Record>>,
    /// What only some refusals carry (boxed so the common error stays small).
    pub extra: Option<Box<CallExtra>>,
}

/// The parts of a refusal that only some answers state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallExtra {
    /// The daemon's own head, from the `SessionHeadMismatch` detail a refused session call's
    /// error carries; None without one.
    pub head: Option<crate::wire::Head>,
    /// Which limit shed a capacity refusal (one of `tables::CAPACITY_LIMIT_NAMES`, "unknown"
    /// when the daemon states none or one this client cannot name); "" on any other answer.
    pub capacity_limit: String,
    /// The wait a capacity refusal states before the request may be sent again (a daemon's
    /// rate states the time until the caller's next token, as a `google.rpc.RetryInfo`
    /// detail); None when it states none, and on every other answer.
    pub retry_after: Option<std::time::Duration>,
}

impl CallError {
    /// Whether this is the daemon's refusal of a session call, close or attach because
    /// another worker attached the session (or its ownership generation is spent): reason
    /// permission, not dispatched, and no end of the session. Nothing ran.
    pub fn stale_owner(&self) -> bool {
        self.code == "failed_precondition"
            && self.session_ended.is_none()
            && self.not_dispatched.as_deref() == Some("permission")
    }

    /// Whether this is the daemon's refusal of an attach whose checkpoint is not the
    /// session's head (a call ran after the checkpoint was saved), told by its constant
    /// text. Nothing ran, and ownership did not move.
    pub fn checkpoint_mismatch(&self) -> bool {
        self.code == "failed_precondition"
            && self.session_ended.is_none()
            && self.not_dispatched.as_deref() == Some("request")
            && self.message == CHECKPOINT_MISMATCH_TEXT
    }
}

impl CallError {
    /// The daemon's head, when this is its refusal of a session call whose head is not the
    /// session's: the attach's checkpoint-mismatch text and, beside it, the daemon's head
    /// as a `SessionHeadMismatch` detail (`client.headMismatchDetail`). Nothing ran.
    pub fn head_mismatch(&self) -> Option<&crate::wire::Head> {
        self.checkpoint_mismatch().then_some(()).and(self.extra.as_deref()?.head.as_ref())
    }

    /// Which limit shed a capacity refusal (one of `tables::CAPACITY_LIMIT_NAMES`: "unknown"
    /// when the daemon states none or one this client cannot name); "" on any other answer.
    pub fn capacity_limit(&self) -> &str {
        self.extra.as_deref().map_or("", |x| x.capacity_limit.as_str())
    }

    /// The wait a refusal marked not dispatched, reason capacity, states before the request
    /// may be sent again (Go: `sandbox.RetryAfterOf`); None on any other answer. The client
    /// already waits it out and sends the request again on its own, within
    /// [`crate::client::Client::with_rate_limit_retries`], so an error that carries it is
    /// one the client gave up on.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        if self.not_dispatched.as_deref() != Some("capacity") || self.answer_not_bound {
            return None;
        }
        self.extra.as_deref()?.retry_after
    }
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        match &self.not_dispatched {
            Some(reason) => write!(f, " (not dispatched: {reason}; nothing ran)"),
            None => write!(f, " (the call may have run)"),
        }
    }
}

impl std::error::Error for CallError {}

/// Connect's code for an HTTP status that came without a Connect error body.
fn http_status_code(status: u16) -> &'static str {
    match status {
        400 => "internal",
        401 => "unauthenticated",
        403 => "permission_denied",
        404 => "unimplemented",
        429 | 502..=504 => "unavailable",
        _ => "unknown",
    }
}

/// A protobuf varint as Go's decoder reads one (`protowire.ConsumeVarint`): at most ten
/// bytes, the tenth no more than 1, so no bit past the 64th is set.
fn varint(b: &[u8], i: &mut usize) -> Result<u64, ()> {
    let mut v = 0u64;
    for n in 0..10 {
        let c = *b.get(*i).ok_or(())?;
        *i += 1;
        if n == 9 && c > 1 {
            return Err(());
        }
        v |= u64::from(c & 0x7f) << (7 * n);
        if c & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(())
}

/// One field of a protobuf message: a varint or the bytes of a length-delimited field
/// (fixed-width fields are skipped by `fields`).
enum Wire<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

/// The fields of a protobuf message in order, read one at a time and none kept, so a detail
/// of millions of fields costs no more memory than its own bytes; an Err where Go's decoder
/// (`proto.Unmarshal`) refuses the bytes, at which every caller stops: a bad varint, a field
/// number of 0 or past 2^29-1, a length past the end, wire type 6 or 7. A fixed-width field
/// is skipped, as an unknown field is. A group (wire types 3 and 4) is refused, which Go
/// skips when it is well formed: no plimsoll message has one, and refusing is the safe side.
fn fields(b: &[u8]) -> impl Iterator<Item = Result<(u64, Wire<'_>), ()>> {
    let mut i = 0;
    std::iter::from_fn(move || next_field(b, &mut i).transpose())
}

/// The next field from `b[*i]` on, None at the end.
fn next_field<'a>(b: &'a [u8], i: &mut usize) -> Result<Option<(u64, Wire<'a>)>, ()> {
    while *i < b.len() {
        let tag = varint(b, i)?;
        let (field, wire) = (tag >> 3, tag & 7);
        if field == 0 || field > (1 << 29) - 1 {
            return Err(());
        }
        match wire {
            0 => return Ok(Some((field, Wire::Varint(varint(b, i)?)))),
            2 => {
                let n = usize::try_from(varint(b, i)?).map_err(|_| ())?;
                let end = i.checked_add(n).filter(|&e| e <= b.len()).ok_or(())?;
                let v = &b[*i..end];
                *i = end;
                return Ok(Some((field, Wire::Bytes(v))));
            }
            1 | 5 => *i = i.checked_add(if wire == 1 { 8 } else { 4 }).filter(|&e| e <= b.len()).ok_or(())?,
            _ => return Err(()),
        }
    }
    Ok(None)
}

/// A proto3 string field: valid UTF-8, or the message is refused, as Go refuses it.
fn utf8(m: &[u8]) -> Result<String, ()> {
    std::str::from_utf8(m).map(str::to_owned).map_err(|_| ())
}

/// An `int32` or enum field on the wire: Go keeps the low 32 bits as a signed number.
#[allow(clippy::cast_possible_truncation)]
fn int32(x: u64) -> i32 {
    (x as u32).cast_signed()
}

/// What one error detail states, decoded from its protobuf bytes by hand as Go's decoder
/// decodes it (`tests/reference.rs` holds each to Go's reading of the same bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Detail {
    /// `NotDispatched`: the reason's number (field 1, an enum) and the limit's (field 3, an
    /// enum; 0 when none is stated).
    NotDispatched { reason: i32, limit: i32 },
    /// `SessionEnded`: the reason's number (field 1) and the detail (field 2, a string).
    SessionEnded { reason: i32, detail: String },
    /// `UnansweredCall`: the record (field 1, a `RunRecord`), if the detail carries one.
    Unanswered(Option<Box<Record>>),
    /// `SessionHeadMismatch`: the daemon's head (field 1, a `SessionCheckpoint`), if present.
    HeadMismatch(Option<crate::wire::Head>),
    /// `google.rpc.RetryInfo`: its `retry_delay` (field 1, a `google.protobuf.Duration`), when
    /// it states a positive one within protobuf's range for a Duration.
    RetryInfo(Option<std::time::Duration>),
}

/// Decodes the detail named `kind` (a full protobuf name such as `plimsoll.v1.NotDispatched`),
/// or Err when Go's decoder would refuse the bytes. A field the message does not know, or
/// one of a wire type its number does not have, is skipped, as Go skips it; a number or a
/// string given twice keeps the last; a message given twice is merged, field by field, as
/// protobuf requires. None for a kind this client does not read.
pub fn decode_detail(kind: &str, b: &[u8]) -> Option<Result<Detail, ()>> {
    let decoded = match kind {
        "plimsoll.v1.NotDispatched" => (|| {
            let (mut reason, mut limit) = (0, 0);
            for field in fields(b) {
                match field? {
                    (1, Wire::Varint(x)) => reason = int32(x),
                    (3, Wire::Varint(x)) => limit = int32(x),
                    _ => {}
                }
            }
            Ok(Detail::NotDispatched { reason, limit })
        })(),
        "plimsoll.v1.SessionEnded" => (|| {
            let (mut reason, mut detail) = (0, String::new());
            for field in fields(b) {
                match field? {
                    (1, Wire::Varint(x)) => reason = int32(x),
                    (2, Wire::Bytes(m)) => detail = utf8(m)?,
                    _ => {}
                }
            }
            Ok(Detail::SessionEnded { reason, detail })
        })(),
        "plimsoll.v1.UnansweredCall" => (|| {
            let mut record: Option<Box<Record>> = None;
            for field in fields(b) {
                if let (1, Wire::Bytes(m)) = field? {
                    decode_record(m, record.get_or_insert_with(Box::default))?;
                }
            }
            Ok(Detail::Unanswered(record))
        })(),
        "plimsoll.v1.SessionHeadMismatch" => (|| {
            let mut head: Option<crate::wire::Head> = None;
            for field in fields(b) {
                if let (1, Wire::Bytes(m)) = field? {
                    // A message given twice is merged, field by field.
                    let h = head.get_or_insert_with(Default::default);
                    for field in fields(m) {
                        match field? {
                            (1, Wire::Varint(x)) => h.generation = x,
                            (2, Wire::Varint(x)) => h.calls = x,
                            (3, Wire::Bytes(t)) => h.last_record_sha256 = utf8(t)?,
                            _ => {}
                        }
                    }
                }
            }
            Ok(Detail::HeadMismatch(head))
        })(),
        "google.rpc.RetryInfo" => (|| {
            let (mut seconds, mut nanos, mut stated) = (0i64, 0i32, false);
            for field in fields(b) {
                if let (1, Wire::Bytes(m)) = field? {
                    // A message given twice is merged, field by field.
                    stated = true;
                    for field in fields(m) {
                        match field? {
                            // An int64 and an int32, as protobuf reads them off a varint.
                            #[allow(clippy::cast_possible_wrap)]
                            (1, Wire::Varint(x)) => seconds = x as i64,
                            (2, Wire::Varint(x)) => nanos = int32(x),
                            _ => {}
                        }
                    }
                }
            }
            // Within protobuf's range for a Duration (google/protobuf/duration.proto), the
            // seconds and nanoseconds of one sign, and positive.
            let in_range = (-315_576_000_000..=315_576_000_000).contains(&seconds)
                && (-999_999_999..=999_999_999).contains(&nanos)
                && !(seconds > 0 && nanos < 0)
                && !(seconds < 0 && nanos > 0);
            let wait = (stated && in_range && (seconds > 0 || (seconds == 0 && nanos > 0)))
                .then(|| std::time::Duration::new(seconds.unsigned_abs(), nanos.unsigned_abs()));
            Ok(Detail::RetryInfo(wait))
        })(),
        _ => return None,
    };
    Some(decoded)
}

/// Merges the `RunRecord` in `b` into `r`, as Go's decoder merges a message field that
/// arrives more than once.
fn decode_record(b: &[u8], r: &mut Record) -> Result<(), ()> {
    for field in fields(b) {
        let (field, v) = field?;
        match v {
            Wire::Varint(x) => match field {
                // uint32: Go keeps the low 32 bits.
                #[allow(clippy::cast_possible_truncation)]
                1 => r.version = x as u32,
                // int64 on the wire is the two's complement bits, so the cast is the decoding.
                #[allow(clippy::cast_possible_wrap)]
                8 => r.started_unix_ms = x as i64,
                #[allow(clippy::cast_possible_wrap)]
                9 => r.ended_unix_ms = x as i64,
                11 => r.sequence = x,
                19 => r.warm = x != 0,
                _ => {}
            },
            Wire::Bytes(m) => {
                let slot = match field {
                    2 => &mut r.request_sha256,
                    3 => &mut r.result_sha256,
                    4 => &mut r.provider,
                    5 => &mut r.isolation,
                    6 => &mut r.environment,
                    7 => &mut r.policy,
                    10 => &mut r.session,
                    12 => &mut r.previous_sha256,
                    13 => &mut r.sha256,
                    14 => &mut r.software_identity,
                    15 => &mut r.software_rule_id,
                    16 => &mut r.unanswered,
                    17 => &mut r.instance,
                    18 => &mut r.isolation_qualification,
                    20 => &mut r.daemon_version,
                    _ => continue,
                };
                *slot = utf8(m)?;
            }
        }
    }
    Ok(())
}

/// A key of the error envelope matches a field's name as Go's `encoding/json` matches it:
/// exactly, or with each ASCII letter in either case and the two runes outside ASCII that
/// fold to an ASCII letter (`FOLD`) standing for it (`foldName` in `encoding/json/fold.go`).
fn key_is(key: &str, name: &str) -> bool {
    let mut k = key.chars();
    for want in name.chars() {
        let Some(c) = k.next() else { return false };
        let c = FOLD.iter().find(|(r, _)| *r == c).map_or(c, |&(_, a)| a);
        if !c.eq_ignore_ascii_case(&want) {
            return false;
        }
    }
    k.next().is_none()
}

/// The runes outside ASCII whose case-fold set holds an ASCII letter, with that letter:
/// the long s and the Kelvin sign (`tests/reference.rs` checks the list against Go's).
pub const FOLD: [(char, char); 2] = [('\u{17f}', 'S'), ('\u{212a}', 'K')];

/// The error envelope as Connect reads it into its struct with `encoding/json`: a key
/// matched as [`key_is`] says, the last of two keys for one field winning, null leaving a
/// field as it was (and a null list of details emptying it). Err where `encoding/json` or
/// Connect's detail reader fails, which makes Connect read the answer as having no body.
struct Envelope<'a> {
    code: &'a str,
    message: &'a str,
    /// Each detail's type and its value's bytes; None for a detail given as JSON null.
    details: Vec<Option<(String, Vec<u8>)>>,
}

/// Borrowed, never copied: a detail's value can be nearly the whole 32 MiB an answer may be.
fn string_into<'a>(slot: &mut &'a str, v: &'a Value) -> Result<(), ()> {
    match v {
        Value::String(s) => *slot = s,
        Value::Null => {}
        _ => return Err(()),
    }
    Ok(())
}

fn envelope(v: &Value) -> Result<Envelope<'_>, ()> {
    let mut e = Envelope { code: "", message: "", details: Vec::new() };
    let members = match v {
        Value::Null => return Ok(e),
        Value::Object(m) => m,
        _ => return Err(()),
    };
    for (key, val) in members {
        if key_is(key, "code") {
            string_into(&mut e.code, val)?;
        } else if key_is(key, "message") {
            string_into(&mut e.message, val)?;
        } else if key_is(key, "details") {
            e.details = match val {
                Value::Null => Vec::new(),
                Value::Array(items) => items.iter().map(wire_detail).collect::<Result<_, _>>()?,
                _ => return Err(()),
            };
        }
    }
    Ok(e)
}

fn wire_detail(v: &Value) -> Result<Option<(String, Vec<u8>)>, ()> {
    let members = match v {
        Value::Null => return Ok(None),
        Value::Object(m) => m,
        _ => return Err(()),
    };
    let (mut kind, mut value) = ("", "");
    for (key, val) in members {
        if key_is(key, "type") {
            string_into(&mut kind, val)?;
        } else if key_is(key, "value") {
            string_into(&mut value, val)?;
        }
    }
    // A type without a '/' gets Connect's prefix; the message is named by what follows the
    // last '/', as the protobuf registry resolves a type URL.
    let name = kind.rsplit('/').next().unwrap_or("").to_owned();
    Ok(Some((name, base64::decode_detail(value).map_err(drop)?)))
}

/// Connect's code for the envelope's code text, as `connect.Code.UnmarshalText` and the
/// client read it: one of the sixteen names; `code_N` for N past the sixteen reads unknown;
/// anything else (empty, `code_0`, a name in other case) leaves the code to the HTTP status.
fn connect_code(text: &str, status: u16) -> String {
    if CONNECT_CODES.contains(&text) {
        return text.to_owned();
    }
    if let Some(n) = text.strip_prefix("code_")
        && !n.is_empty()
        && n.bytes().all(|c| c.is_ascii_digit())
        && let Ok(n) = n.parse::<u32>()
        && n > 16
    {
        return "unknown".to_owned();
    }
    http_status_code(status).to_owned()
}

/// Reads an error answer as the Go client reads it (`tests/reference.rs` holds it to the Go
/// client's readings of the same answers): `status` and `body` are the HTTP answer's,
/// `bound` says whether it carried this request's ID back exactly once, and `mark` is the
/// first not-dispatched header, if any.
///
/// The body is read as Connect reads an error: a body that is not an envelope is read as
/// none (the code from the status, the header's mark believed). A body this client's JSON
/// reader refuses where Go's reads it (not UTF-8, a key twice) is not read the way Go reads
/// it, so nothing in that answer is believed, the header's mark included. Of the details,
/// the first of each kind that decodes counts, as in the Go client; a detail given as JSON
/// null makes the answer one neither client reads: the code is the HTTP status's, and
/// nothing in it is believed (the Go client's reading since finding release-88's fix).
pub fn error_from_wire(status: u16, body: &[u8], bound: bool, mark: Option<&str>) -> CallError {
    let parsed = crate::json::parse_bytes(body);
    let unlike_go = matches!(&parsed, Err(e) if e.stricter_than_go);
    let body = parsed.ok();
    let env = body.as_ref().and_then(|v| envelope(v).ok());
    let null_detail = env.as_ref().is_some_and(|e| e.details.iter().any(Option::is_none));
    let unlike_go = unlike_go || null_detail;
    let code = match &env {
        Some(e) if !null_detail => connect_code(e.code, status),
        _ => http_status_code(status).to_owned(),
    };
    let message = env.as_ref().map(|e| e.message).filter(|m| !m.is_empty());
    let message = message.map_or_else(|| format!("HTTP {status}"), str::to_owned);
    let mut e = CallError {
        code,
        message,
        not_dispatched: None,
        session_ended: None,
        answer_not_bound: false,
        unanswered: None,
        extra: None,
    };
    if !bound {
        e.answer_not_bound = true;
        e.message.push_str(" (the answer does not carry this request's ID back)");
        return e;
    }
    if unlike_go {
        e.message.push_str(" (an answer this client cannot read as Go's client does; nothing in it is believed)");
        return e;
    }
    let mut unanswered_seen = false;
    let mut retry_seen = false;
    let mut retry_after = None;
    for (kind, value) in env.iter().flat_map(|e| e.details.iter()).flatten() {
        // An undecodable detail states nothing; in particular not that nothing ran.
        let Some(Ok(d)) = decode_detail(kind, value) else { continue };
        let name = |names: &[&'static str], r: i32| -> &'static str {
            usize::try_from(r).ok().and_then(|r| names.get(r).copied()).unwrap_or("unknown")
        };
        match d {
            Detail::NotDispatched { reason, limit } if e.not_dispatched.is_none() => {
                e.not_dispatched = Some(name(&REFUSAL_NAMES, reason).to_owned());
                if e.not_dispatched.as_deref() == Some("capacity") {
                    let slot = &mut e.extra.get_or_insert_with(Default::default).capacity_limit;
                    name(&CAPACITY_LIMIT_NAMES, limit).clone_into(slot);
                }
            }
            Detail::SessionEnded { reason, .. } if e.session_ended.is_none() => {
                // The detail itself says the session ended, so an unspecified reason is not "open".
                let r = name(&SESSION_END_NAMES, reason);
                e.session_ended = Some(if r == "open" { "unknown" } else { r }.to_owned());
            }
            Detail::Unanswered(r) if !unanswered_seen => {
                unanswered_seen = true;
                e.unanswered = r;
            }
            Detail::HeadMismatch(h) if e.extra.as_ref().is_none_or(|x| x.head.is_none()) && h.is_some() => {
                e.extra.get_or_insert_with(Default::default).head = h;
            }
            Detail::RetryInfo(w) if !retry_seen => {
                retry_seen = true;
                retry_after = w;
            }
            _ => {}
        }
    }
    if e.not_dispatched.is_none()
        && let Some(m) = mark
        && m != "unknown"
        && REFUSAL_NAMES.contains(&m)
    {
        e.not_dispatched = Some(m.to_owned());
    }
    // A refusal marked not dispatched ran nothing, so it has no call to record.
    if e.not_dispatched.is_some() {
        e.unanswered = None;
    }
    // The wait is believed only beside the capacity mark: on anything else it would invite
    // sending again a call that may have run.
    if e.not_dispatched.as_deref() == Some("capacity") && retry_after.is_some() {
        e.extra.get_or_insert_with(Default::default).retry_after = retry_after;
    }
    e
}
