//! Run-record digests and the checks every plimsoll client makes on them, ported from the
//! Go `record` package (`record/record.go`, `record/fields.go`) and specified in
//! `docs/run-records.md`.
//!
//! A digest is lowercase hex SHA-256 over a length-prefixed encoding: every value, the
//! domain included, is its length as an unsigned 64-bit big-endian integer followed by its
//! bytes, and a field is its name encoded that way followed by its value encoded that way.

use std::fmt;

use crate::sha256::{Sha256, digest, hex};
use crate::tables::{
    LAST_RETIRED_RECORD_VERSION, MAX_DAEMON_VERSION_BYTES, MAX_QUALIFICATION_BYTES, MAX_SOFTWARE_IDENTITIES,
    MAX_SOFTWARE_IDENTITY_BYTES, QUALIFICATION_FORBIDDEN, RECORD_FIELDS, RECORD_VERSION, REQUEST_DOMAINS,
    RESULT_DOMAINS, RETIRED_RECORD_VERSION_TEXT, TIERS, UNANSWERED_CODES,
};
use crate::wire::{
    FilesAnswer, FilesOp, FilesResult, FilesRun, Payload, Record, Request, Response, RunResult, SoftwareRule,
};

/// Which kind of rule a record broke: the seven kinds Go's errors tell apart, which the
/// shared test cases (`internal/clientcases`) name.
/// Every one of them means the call may have run, so none is ever a safe retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// The answer does not have the protocol's shape.
    Malformed,
    /// An answered run came back without its record.
    NoRecord,
    /// A record version this client does not read, or, live, not the current one.
    Version,
    /// A stored record of a retired version (1 to 3, retired by the decision of 2026-12-10):
    /// it may be genuine, and an older verifier still checks it.
    Retired,
    /// A digest, the evidence, or a bound the record states does not hold.
    Mismatch,
    /// A session call's record does not continue the chain this caller has seen.
    Chain,
    /// The record's tier is below the request's isolation floor.
    Floor,
}

impl Check {
    pub fn name(self) -> &'static str {
        match self {
            Check::Malformed => "malformed",
            Check::NoRecord => "no_record",
            Check::Version => "version",
            Check::Retired => "retired",
            Check::Mismatch => "mismatch",
            Check::Chain => "chain",
            Check::Floor => "floor",
        }
    }
}

/// Why a record was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub check: Check,
    pub why: String,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "run record refused ({}): {}; the call may have run", self.check.name(), self.why)
    }
}

impl std::error::Error for Refused {}

fn refuse<T>(check: Check, why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused { check, why: why.into() })
}

// The domains open each encoding, so a digest of one kind never equals one of another.
// The only domains that cover the files kind: under an earlier one a files payload is no kind.
const FILES_REQUEST_DOMAIN: &str = "plimsoll.run-request.v3";
const FILES_RESULT_DOMAIN: &str = "plimsoll.run-result.v2";

/// The request domain a request stating `protocol` is hashed under: that of the highest
/// first protocol at or below it (`record.requestDomainFor`).
fn request_domain(protocol: u32) -> &'static str {
    REQUEST_DOMAINS.iter().rev().find(|(first, _)| *first <= protocol).map_or(REQUEST_DOMAINS[0].1, |(_, d)| d)
}

/// The result domain a record of `version` hashes its result under (`record.ResultDomains`);
/// the current version's for a version no release wrote.
fn result_domain(version: u32) -> &'static str {
    RESULT_DOMAINS
        .iter()
        .find(|(v, _)| *v == version)
        .or_else(|| RESULT_DOMAINS.last())
        .map(|(_, d)| *d)
        .expect("a table of domains")
}

struct Encoder(Sha256);

impl Encoder {
    fn new(domain: &str) -> Encoder {
        let mut e = Encoder(Sha256::new());
        e.value(domain.as_bytes());
        e
    }

    fn value(&mut self, b: &[u8]) {
        self.0.update(&(b.len() as u64).to_be_bytes());
        self.0.update(b);
    }

    fn bytes(&mut self, name: &str, v: &[u8]) {
        self.value(name.as_bytes());
        self.value(v);
    }

    fn str(&mut self, name: &str, v: &str) {
        self.bytes(name, v.as_bytes());
    }

    // Integers are decimal ASCII with a leading "-" when negative; booleans "true" or
    // "false"; both are what Rust's Display writes.
    fn int(&mut self, name: &str, v: impl fmt::Display) {
        self.str(name, &v.to_string());
    }

    fn bool(&mut self, name: &str, v: bool) {
        self.str(name, if v { "true" } else { "false" });
    }

    // Floating-point values are their IEEE 754 binary64 bits, big-endian, 8 bytes each.
    fn floats(&mut self, name: &str, vs: &[f64]) {
        let b: Vec<u8> = vs.iter().flat_map(|v| v.to_bits().to_be_bytes()).collect();
        self.bytes(name, &b);
    }

    fn sum(self) -> String {
        hex(&self.0.finish())
    }
}

/// The request digest of a Run request or a session call: the protocol number, the
/// floor, the timeout, the software rule and the payload as sent. The trace ID and the
/// session ID are left out.
pub fn request_digest(r: &Request) -> String {
    let domain = request_domain(r.protocol);
    let mut e = Encoder::new(domain);
    e.int("protocol", r.protocol);
    e.str("minimum_isolation", &r.minimum_isolation);
    e.int("timeout_ms", r.timeout_ms);
    e.str("software_mode", &r.software_rule.mode);
    e.int("software_identities", r.software_rule.identities.len());
    for id in &r.software_rule.identities {
        e.str("software_identity", id);
    }
    match &r.payload {
        Payload::JavaScript { code, grant_profile } => {
            e.str("kind", "javascript");
            e.str("code", code);
            e.str("grant_profile", grant_profile);
        }
        Payload::Project { grant_profile, files, steps, artifacts } => {
            e.str("kind", "project");
            e.str("grant_profile", grant_profile);
            e.int("files", files.len());
            for f in files {
                e.str("file_path", &f.path);
                e.str("file_content", &f.content);
            }
            e.int("steps", steps.len());
            for s in steps {
                e.str("step_command", s);
            }
            e.int("artifacts", artifacts.len());
            for a in artifacts {
                e.str("artifact_path", a);
            }
        }
        Payload::Cell { language, code, files } => {
            e.str("kind", "cell");
            e.str("language", language);
            e.str("code", code);
            e.int("files", files.len());
            for f in files {
                e.str("file_path", &f.path);
                e.str("file_content", &f.content);
            }
        }
        Payload::Module { model, end_time, step, rows } => {
            e.str("kind", "module");
            e.str("model", model);
            e.floats("end_time", &[*end_time]);
            e.floats("step", &[*step]);
            e.int("rows", rows.len());
            for row in rows {
                e.floats("row_values", row);
            }
        }
        Payload::Files(f) if domain == FILES_REQUEST_DOMAIN => {
            e.str("kind", "files");
            files_request(&mut e, f);
        }
        Payload::None | Payload::Files(_) => e.str("kind", ""),
    }
    e.sum()
}

/// A file call's request: the scope by its number, the operation by its word, then its
/// fields; paths and contents are bytes (`record.filesRequest`).
fn files_request(e: &mut Encoder, f: &FilesRun) {
    e.int("scope", f.scope);
    e.str("op", f.op.word());
    match &f.op {
        FilesOp::None => {}
        FilesOp::Stat { path } => e.bytes("path", path),
        FilesOp::Read { path, offset, max_bytes } => {
            e.bytes("path", path);
            e.int("offset", offset);
            e.int("max_bytes", max_bytes);
        }
        FilesOp::Write { path, content, mode, make_parents } => {
            e.bytes("path", path);
            e.bytes("content", content);
            e.int("write_mode", mode);
            e.bool("make_parents", *make_parents);
        }
        FilesOp::List { path, recursive, glob, after, budget_bytes } => {
            e.bytes("path", path);
            e.bool("recursive", *recursive);
            e.bytes("match", glob);
            e.bytes("after", after);
            e.int("budget_bytes", budget_bytes);
        }
        FilesOp::ReadMany { paths, max_bytes_each, budget_bytes } => {
            e.int("paths", paths.len());
            for p in paths {
                e.bytes("path", p);
            }
            e.int("max_bytes_each", max_bytes_each);
            e.int("budget_bytes", budget_bytes);
        }
        FilesOp::MakeDir { path, parents } => {
            e.bytes("path", path);
            e.bool("parents", *parents);
        }
        FilesOp::Remove { path, dir } => {
            e.bytes("path", path);
            e.bool("dir", *dir);
        }
        FilesOp::Rename { from_path, to_path, replace } => {
            e.bytes("from_path", from_path);
            e.bytes("to_path", to_path);
            e.bool("replace", *replace);
        }
        FilesOp::Join { path, pieces, mode, make_parents, sha256 } => {
            e.bytes("path", path);
            e.int("pieces", pieces.len());
            for p in pieces {
                e.bytes("piece", p);
            }
            e.int("write_mode", mode);
            e.bool("make_parents", *make_parents);
            e.bytes("sha256", sha256);
        }
    }
}

/// The result digest of an answer as a record of `version` states it: the version fixes
/// the result domain (`record.ResultDigestFor`). Durations, advice and the evidence fields
/// are left out.
pub fn result_digest(resp: &Response, version: u32) -> String {
    let domain = result_domain(version);
    let mut e = Encoder::new(domain);
    match &resp.result {
        RunResult::JavaScript(j) => {
            e.str("kind", "javascript");
            e.int("exit_code", j.exit_code);
            e.bool("timed_out", j.timed_out);
            e.bytes("stdout", &j.stdout);
            e.bytes("stderr", &j.stderr);
            e.bool("stdout_truncated", j.stdout_truncated);
            e.bool("stderr_truncated", j.stderr_truncated);
        }
        RunResult::Project(p) => {
            e.str("kind", "project");
            e.int("outcome", p.outcome);
            e.str("outcome_detail", &p.outcome_detail);
            e.bool("artifacts_truncated", p.artifacts_truncated);
            e.int("steps", p.steps.len());
            for s in &p.steps {
                e.str("step_command", &s.command);
                e.int("step_exit_code", s.exit_code);
                e.bool("step_timed_out", s.timed_out);
                e.bytes("step_stdout", &s.stdout);
                e.bytes("step_stderr", &s.stderr);
                e.bool("step_stdout_truncated", s.stdout_truncated);
                e.bool("step_stderr_truncated", s.stderr_truncated);
            }
            e.int("artifacts", p.artifacts.len());
            for a in &p.artifacts {
                e.str("artifact_path", &a.path);
                e.bytes("artifact_content", &a.content);
            }
        }
        RunResult::Cell(c) => {
            e.str("kind", "cell");
            e.int("exit_code", c.exit_code);
            e.bool("timed_out", c.timed_out);
            e.bytes("stdout", &c.stdout);
            e.bytes("stderr", &c.stderr);
            e.bool("stdout_truncated", c.stdout_truncated);
            e.bool("stderr_truncated", c.stderr_truncated);
            e.bool("interpreter_started", c.interpreter_started);
            e.bool("interpreter_ended", c.interpreter_ended);
        }
        RunResult::Module(m) => {
            e.str("kind", "module");
            e.int("outcome", m.outcome);
            e.str("outcome_detail", &m.outcome_detail);
            e.int("width", m.width);
            e.bytes("stdout", &m.stdout);
            e.bytes("stderr", &m.stderr);
            e.int("runs", m.runs.len());
            for run in &m.runs {
                e.int("run_status", run.status);
                e.floats("run_outputs", &run.outputs);
            }
        }
        RunResult::Files(f) if domain == FILES_RESULT_DOMAIN => {
            e.str("kind", "files");
            files_result(&mut e, f);
        }
        RunResult::None | RunResult::Files(_) => e.str("kind", ""),
    }
    e.sum()
}

/// A file call's result: the outcome and error by their numbers, the errno name, then the
/// answer's operation word ("" for none) and its fields (`record.filesResult`).
fn files_result(e: &mut Encoder, f: &FilesResult) {
    e.int("outcome", f.outcome);
    e.int("error", f.error);
    e.str("errno", &f.errno);
    e.str("op", f.answer.word());
    match &f.answer {
        FilesAnswer::None | FilesAnswer::MakeDir | FilesAnswer::Remove | FilesAnswer::Rename => {}
        FilesAnswer::Stat { kind, size, mode } => {
            e.int("type", kind);
            e.int("size", size);
            e.int("mode", mode);
        }
        FilesAnswer::Read { content, size_at_open } => {
            e.bytes("content", content);
            e.int("size_at_open", size_at_open);
        }
        FilesAnswer::Write { written } | FilesAnswer::Join { written } => e.int("written", written),
        FilesAnswer::List { entries, more } => {
            e.int("entries", entries.len());
            for en in entries {
                e.bytes("entry_path", &en.path);
                e.int("entry_type", en.kind);
                e.int("entry_size", en.size);
            }
            e.bool("more", *more);
        }
        FilesAnswer::ReadMany { items, more } => {
            e.int("items", items.len());
            for it in items {
                e.int("item_error", it.error);
                e.str("item_errno", &it.errno);
                e.bytes("item_content", &it.content);
                e.int("item_size_at_open", it.size_at_open);
            }
            e.bool("more", *more);
        }
    }
}

/// The fields of a version a verifier reads, or None for a retired version or one no
/// release wrote.
fn layout(version: u32) -> Option<&'static [&'static str]> {
    RECORD_FIELDS.iter().find(|(v, _)| *v == version).map(|(_, f)| *f)
}

/// Whether a version is retired (`record.Retired`): written by a release, no longer read.
fn retired(version: u32) -> bool {
    (1..=LAST_RETIRED_RECORD_VERSION).contains(&version)
}

/// One field of a record, as the encoding sees it.
enum Field<'a> {
    Text(&'a str),
    Int(i64),
    Uint(u64),
    Flag(bool),
}

fn field<'a>(r: &'a Record, name: &str) -> Field<'a> {
    match name {
        "request_sha256" => Field::Text(&r.request_sha256),
        "result_sha256" => Field::Text(&r.result_sha256),
        "unanswered" => Field::Text(&r.unanswered),
        "provider" => Field::Text(&r.provider),
        "isolation" => Field::Text(&r.isolation),
        "isolation_qualification" => Field::Text(&r.isolation_qualification),
        "environment" => Field::Text(&r.environment),
        "policy" => Field::Text(&r.policy),
        "software_identity" => Field::Text(&r.software_identity),
        "software_rule_id" => Field::Text(&r.software_rule_id),
        "instance" => Field::Text(&r.instance),
        "warm" => Field::Flag(r.warm),
        "daemon_version" => Field::Text(&r.daemon_version),
        "started_unix_ms" => Field::Int(r.started_unix_ms),
        "ended_unix_ms" => Field::Int(r.ended_unix_ms),
        "session" => Field::Text(&r.session),
        "sequence" => Field::Uint(r.sequence),
        "previous_sha256" => Field::Text(&r.previous_sha256),
        // `name` is only ever a name of the generated RECORD_FIELDS table, never a string of
        // a daemon's answer (a record is read into the struct's fields first), so no answer
        // can reach this. A regenerated table naming a field with no arm above would; the
        // unit test every_generated_field_has_an_arm fails on that before any release.
        _ => unreachable!("no record field {name}"),
    }
}

impl Field<'_> {
    // Whether a record states the field: Go's "set" (a time is set when it is not zero).
    fn set(&self) -> bool {
        match self {
            Field::Text(s) => !s.is_empty(),
            Field::Int(v) => *v != 0,
            Field::Uint(v) => *v != 0,
            Field::Flag(b) => *b,
        }
    }
}

/// A record's own digest, over the fields its version covers (every field of the current
/// version for one no release wrote). The version is the domain's suffix, so a record that
/// names another version cannot keep its digest.
pub fn record_digest(r: &Record) -> String {
    let fields = layout(r.version).or_else(|| layout(RECORD_VERSION)).expect("the current version's layout");
    let mut e = Encoder::new(&format!("plimsoll.run-record.v{}", r.version));
    for &name in fields {
        match field(r, name) {
            Field::Text(s) => e.str(name, s),
            Field::Int(v) => e.int(name, v),
            Field::Uint(v) => e.int(name, v),
            Field::Flag(b) => e.bool(name, b),
        }
    }
    e.sum()
}

/// The SHA-256 of a session ID: what a session call's record carries instead of the ID,
/// which is a capability and never recorded.
pub fn session_fingerprint(session_id: &str) -> String {
    hex(&digest(session_id.as_bytes()))
}

/// A tier's place, weakest first; None for a name that is not one of the five.
fn tier(s: &str) -> Option<usize> {
    TIERS.iter().position(|t| *t == s)
}

/// Whether a record's tier meets a floor (`sandbox.IsolationClass.Meets`): both must be
/// one of the five tiers, and the tier at least as strong.
pub fn meets(tier_name: &str, floor: &str) -> bool {
    matches!((tier(tier_name), tier(floor)), (Some(t), Some(f)) if t >= f)
}

/// A record's isolation qualification: "" or at most 1,024 bytes holding no control
/// character and none of the format characters that reorder or break displayed text.
/// Rust strings are UTF-8 by construction, so the UTF-8 rule holds before this is asked.
pub fn valid_qualification(s: &str) -> bool {
    s.len() <= MAX_QUALIFICATION_BYTES && valid_text(s)
}

/// Text a reader may be shown beside a record's evidence: no control character and none of
/// the format characters that reorder or break displayed text (`record.ValidText`, from the
/// table `QUALIFICATION_FORBIDDEN`).
pub(crate) fn valid_text(s: &str) -> bool {
    !s.chars().any(|c| QUALIFICATION_FORBIDDEN.iter().any(|&(lo, hi)| (lo..=hi).contains(&(c as u32))))
}

fn version_part_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'.' || c == b'-'
}

/// A record's daemon version: "", "(devel)", or a Go module version such as "v0.28.0" or
/// a pseudo-version, at most 128 bytes (`tables::DAEMON_VERSION_PATTERN`).
pub(crate) fn valid_daemon_version(s: &str) -> bool {
    if s.is_empty() || s == "(devel)" {
        return true;
    }
    if s.len() > MAX_DAEMON_VERSION_BYTES {
        return false;
    }
    let Some(mut rest) = s.strip_prefix('v').map(str::as_bytes) else { return false };
    for i in 0..3 {
        let n = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return false;
        }
        rest = &rest[n..];
        if i < 2 {
            let Some(r) = rest.strip_prefix(b".") else { return false };
            rest = r;
        }
    }
    for sep in *b"-+" {
        if let Some(r) = rest.strip_prefix(&[sep][..]) {
            let n = r.iter().take_while(|&&c| version_part_char(c)).count();
            if n == 0 {
                return false;
            }
            rest = &r[n..];
        }
    }
    rest.is_empty()
}

fn instance_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-')
}

/// A record's instance: "" or a typed reference such as `k8s-pod-uid:` and a pod's UID
/// (`tables::INSTANCE_PATTERN`).
pub(crate) fn valid_instance(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let b = s.as_bytes();
    let Some(colon) = b.iter().position(|&c| c == b':') else { return false };
    let (kind, rest) = (&b[..colon], &b[colon + 1..]);
    kind.first().is_some_and(u8::is_ascii_lowercase)
        && kind.len() <= 32
        && kind.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && (1..=127).contains(&rest.len())
        && rest.iter().all(|&c| instance_char(c))
}

/// A correlation ID the daemon keeps (`tables::TRACE_ID_PATTERN`).
pub(crate) fn valid_trace_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(instance_char)
}

/// A software identity: 1 to 256 bytes of `tables::SOFTWARE_IDENTITY_PATTERN`.
pub(crate) fn valid_software_identity(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SOFTWARE_IDENTITY_BYTES
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-'))
}

/// Refuses a malformed software rule (`sandbox.SoftwareRule.Validate`).
pub fn validate_software_rule(r: &SoftwareRule) -> Result<(), String> {
    if r.mode.is_empty() && r.identities.is_empty() {
        return Ok(());
    }
    let n = r.identities.len();
    if (r.mode != "exact" && r.mode != "approved")
        || n == 0
        || n > MAX_SOFTWARE_IDENTITIES
        || (r.mode == "exact" && n != 1)
    {
        return Err(format!(
            "software rule needs exact with one identity or approved with 1 to {MAX_SOFTWARE_IDENTITIES} identities"
        ));
    }
    // Go's two refusals, in Go's order for each identity.
    for (i, id) in r.identities.iter().enumerate() {
        if id.is_empty() || id.len() > MAX_SOFTWARE_IDENTITY_BYTES || r.identities[..i].contains(id) {
            return Err("software identity is empty, too long or duplicated".into());
        }
        if !valid_software_identity(id) {
            return Err("software identity contains an invalid character".into());
        }
    }
    Ok(())
}

/// The record ID of a software rule (`sandbox.SoftwareRule.ID`): "" for none,
/// `exact:<identity>` for one identity, else `approved:sha256:` over the identities sorted
/// in byte order and joined by a zero byte.
pub fn software_rule_id(r: &SoftwareRule) -> String {
    if r.mode.is_empty() {
        return String::new();
    }
    if let [only] = r.identities.as_slice() {
        return format!("exact:{only}");
    }
    let mut ids: Vec<&str> = r.identities.iter().map(String::as_str).collect();
    ids.sort_unstable();
    format!("approved:sha256:{}", hex(&digest(ids.join("\0").as_bytes())))
}

/// Whether the selected software meets a rule (`sandbox.SoftwareRule.Allows`).
pub(crate) fn software_rule_allows(r: &SoftwareRule, identity: &str) -> bool {
    r.mode.is_empty() || (!identity.is_empty() && r.identities.iter().any(|i| i == identity))
}

/// The fields of a version a verifier accepts: every version not retired for stored
/// evidence, the current version alone for a live answer. A stored record of a retired
/// version is refused as retired, not as forged and not as unknown (`record.readable`).
fn readable(version: u32, live: bool) -> Result<&'static [&'static str], Refused> {
    let first = RECORD_FIELDS[0].0;
    match layout(version) {
        None if retired(version) && !live => {
            refuse(Check::Retired, format!("a version {version} record: {RETIRED_RECORD_VERSION_TEXT}"))
        }
        None if live && retired(version) => refuse(
            Check::Version,
            format!(
                "the daemon answered with version {version}; this client requires version {RECORD_VERSION} of a live answer"
            ),
        ),
        None => refuse(
            Check::Version,
            format!(
                "version {version}; this client reads versions {first} to {RECORD_VERSION} (a higher number means a newer plimsoll wrote it, so upgrade the client)"
            ),
        ),
        Some(_) if live && version != RECORD_VERSION => refuse(
            Check::Version,
            format!(
                "the daemon answered with version {version}; this client requires version {RECORD_VERSION} of a live answer"
            ),
        ),
        Some(l) => Ok(l),
    }
}

/// What a record states on its own (`record.statesOnly`): a kind of call its version
/// records, a result digest or an error code, exactly one, a code from the closed set, one
/// of the five tiers, no end before its start, a typed instance, a qualification and a
/// daemon version within their bounds, no field its version does not cover, and its own
/// digest. The record of a call lost across a takeover is checked by this and the chain.
fn states_only(fields: &[&str], r: &Record) -> Result<(), Refused> {
    for (name, text) in [
        ("provider", &r.provider),
        ("isolation", &r.isolation),
        ("isolation qualification", &r.isolation_qualification),
    ] {
        if !valid_text(text) {
            return refuse(
                Check::Mismatch,
                format!("the record's {name} holds a control or bidirectional format character"),
            );
        }
    }
    let unanswered = !r.unanswered.is_empty();
    if unanswered != r.result_sha256.is_empty() {
        return refuse(
            Check::Mismatch,
            "a record states a result or, for an unanswered call, an error code, exactly one",
        );
    }
    if unanswered && !UNANSWERED_CODES.contains(&r.unanswered.as_str()) {
        return refuse(
            Check::Mismatch,
            format!("an unanswered call's record names {:?}, not a Connect code", r.unanswered),
        );
    }
    if tier(&r.isolation).is_none() {
        return refuse(
            Check::Mismatch,
            format!("the record's isolation {:?} is not a tier ({})", r.isolation, TIERS.join(", ")),
        );
    }
    if r.ended_unix_ms < r.started_unix_ms {
        return refuse(Check::Mismatch, "the record ends before it starts");
    }
    if !valid_instance(&r.instance) {
        return refuse(Check::Mismatch, format!("the record's instance {:?} is not a typed reference", r.instance));
    }
    if !valid_qualification(&r.isolation_qualification) {
        return refuse(
            Check::Mismatch,
            format!(
                "the record's isolation qualification is over {MAX_QUALIFICATION_BYTES} bytes or holds a control or bidirectional format character"
            ),
        );
    }
    if !valid_daemon_version(&r.daemon_version) {
        return refuse(
            Check::Mismatch,
            format!("the record's daemon version {:?} is not a module version or (devel)", r.daemon_version),
        );
    }
    for &name in layout(RECORD_VERSION).expect("the current version's layout") {
        if !fields.contains(&name) && field(r, name).set() {
            return refuse(
                Check::Mismatch,
                format!("a version {} record does not cover {name}, so it cannot state one", r.version),
            );
        }
    }
    let d = record_digest(r);
    if r.sha256 != d {
        return refuse(Check::Mismatch, format!("record digest {}, its fields digest to {d}", r.sha256));
    }
    Ok(())
}

/// Verifies what a stored record states on its own, under any published version
/// (`record.CheckStored`). Checking it against its request and answer is `check_exchange`'s.
pub fn check_stored(r: &Record) -> Result<(), Refused> {
    states_only(readable(r.version, false)?, r)
}

/// A request's isolation floor as the daemon reads it: "" is none, and anything but
/// process, container, kernel or vm is a request no daemon runs.
fn floor_of(floor: &str) -> Result<Option<&str>, Refused> {
    match floor {
        "" => Ok(None),
        "process" | "container" | "kernel" | "vm" => Ok(Some(floor)),
        _ => refuse(Check::Mismatch, format!("the request's isolation floor {floor:?} is not one a daemon accepts")),
    }
}

fn check_floor(isolation: &str, floor: Option<&str>) -> Result<(), Refused> {
    match floor {
        Some(f) if !meets(isolation, f) => refuse(
            Check::Floor,
            format!("result isolation {isolation} is below the requested minimum {f}; execution may have occurred"),
        ),
        _ => Ok(()),
    }
}

/// Whether a record of `version` can record a call of `kind` sent under `protocol`: a
/// files call only under a version whose result domain covers the kind, and from the first
/// protocol hashed under the request domain that does (`record.spec.recordsKind`).
fn records_kind(kind: &str, protocol: u32, version: u32) -> Result<(), Refused> {
    if kind != "files" {
        return Ok(());
    }
    if result_domain(version) != FILES_RESULT_DOMAIN {
        return refuse(
            Check::Mismatch,
            format!(
                "a version {version} record cannot record a files call; its result domain {} does not cover the kind",
                result_domain(version)
            ),
        );
    }
    if request_domain(protocol) != FILES_REQUEST_DOMAIN {
        return refuse(Check::Mismatch, format!("a files call states protocol {protocol}, before file calls began"));
    }
    Ok(())
}

/// What breaks the rule a file call's outcome, error and answer follow (`record.filesAnswer`),
/// None for nothing. Completed with no error carries exactly one answer, of the operation
/// asked (`asked`, None when the request is not at hand) and no errno name; completed with an
/// error carries none; timed out, protocol error and runner failed carry no answer, error or
/// errno name; no other outcome is a file call's. A `read_many` item carries its bytes or its
/// error, never both, and no errno name without an error.
fn files_answer_problem(f: &FilesResult, asked: Option<&str>) -> Option<String> {
    const COMPLETED: i32 = 1;
    let answer = f.answer.word();
    match f.outcome {
        COMPLETED => {
            if f.error != 0 {
                return (!answer.is_empty()).then(|| {
                    format!("the file call's result states the error {} and carries a {answer} answer", f.error)
                });
            }
            if !f.errno.is_empty() {
                return Some("the file call's result states no error and an errno name".into());
            }
            if answer.is_empty() {
                return Some("the completed file call's result states no error and carries no answer".into());
            }
            if let Some(asked) = asked
                && answer != asked
            {
                let what = if asked.is_empty() { "no operation" } else { asked };
                return Some(format!("a {what} call answered with a {answer} answer"));
            }
            if let FilesAnswer::ReadMany { items, .. } = &f.answer {
                for (i, it) in items.iter().enumerate() {
                    if it.error != 0 && (!it.content.is_empty() || it.size_at_open != 0) {
                        return Some(format!("read_many item {i} states the error {} and carries bytes", it.error));
                    }
                    if it.error == 0 && !it.errno.is_empty() {
                        return Some(format!("read_many item {i} states no error and an errno name"));
                    }
                }
            }
            None
        }
        3..=5 => (!answer.is_empty() || f.error != 0 || !f.errno.is_empty()).then(|| {
            format!(
                "the file call that ended with the outcome {} states an error, an errno name or an answer",
                f.outcome
            )
        }),
        n => Some(format!("the outcome {n} is not one a file call has")),
    }
}

/// Everything an answered call's record states that the caller can recompute, and that
/// its evidence meets the request's floor and software rule (`record.check`).
fn check(req: &Request, resp: &Response, live: bool) -> Result<Record, Refused> {
    if let Err(why) = validate_software_rule(&req.software_rule) {
        return refuse(Check::Mismatch, format!("invalid software rule: {why}"));
    }
    let floor = floor_of(&req.minimum_isolation)?;
    let Some(r) = resp.record.as_ref() else {
        return refuse(Check::NoRecord, "the answer carries no run record");
    };
    let fields = readable(r.version, live)?;
    if !r.unanswered.is_empty() {
        return refuse(Check::Mismatch, "an answered call's record states an unanswered code");
    }
    states_only(fields, r)?;
    let (kind, got) = (req.payload.kind(), resp.result.kind());
    records_kind(kind, req.protocol, r.version)?;
    if got.is_empty() || got != kind {
        let what = if got.is_empty() { "no result".to_owned() } else { format!("a {got} result") };
        return refuse(Check::Mismatch, format!("a {kind} request answered with {what}"));
    }
    if let (Payload::Files(run), RunResult::Files(result)) = (&req.payload, &resp.result)
        && let Some(why) = files_answer_problem(result, Some(run.op.word()))
    {
        return refuse(Check::Mismatch, why);
    }
    let covers = |name: &str| fields.contains(&name);
    let request = request_digest(req);
    let result = result_digest(resp, r.version);
    let rule = &req.software_rule;
    if r.request_sha256 != request {
        return refuse(
            Check::Mismatch,
            format!("request digest {}, the request sent digests to {request}", r.request_sha256),
        );
    }
    if r.result_sha256 != result {
        return refuse(
            Check::Mismatch,
            format!("result digest {}, the result received digests to {result}", r.result_sha256),
        );
    }
    if r.provider != resp.sandbox || r.isolation != resp.isolation {
        return refuse(
            Check::Mismatch,
            format!(
                "the record names {} at {:?}, the answer {} at {:?}",
                r.provider, r.isolation, resp.sandbox, resp.isolation
            ),
        );
    }
    if r.environment != resp.environment {
        return refuse(Check::Mismatch, "the record's environment differs from the answer's");
    }
    if covers("instance") && r.instance != resp.instance {
        return refuse(Check::Mismatch, format!("the record's instance {:?} is not the answer's", r.instance));
    }
    if covers("isolation_qualification") && r.isolation_qualification != resp.isolation_qualification {
        return refuse(Check::Mismatch, "the record's isolation qualification is not the answer's");
    }
    if covers("warm") && r.warm != resp.warm {
        return refuse(Check::Mismatch, format!("the record states warm {}, the answer {}", r.warm, resp.warm));
    }
    if covers("daemon_version") && r.daemon_version != resp.daemon_version {
        return refuse(Check::Mismatch, "the record's daemon version is not the answer's");
    }
    if r.software_identity != resp.software_identity
        || r.software_rule_id != software_rule_id(rule)
        || !software_rule_allows(rule, &r.software_identity)
    {
        return refuse(Check::Mismatch, "selected software or admission rule differs from the request and answer");
    }
    check_floor(&r.isolation, floor)?;
    Ok(r.clone())
}

/// Verifies the record a Run answer carries against the request sent and the answer
/// received (`record.Check`): a live answer, so the current record version only.
pub fn check_run(req: &Request, resp: &Response) -> Result<Record, Refused> {
    let r = check(req, resp, true)?;
    if !r.session.is_empty() || r.sequence != 0 || !r.previous_sha256.is_empty() {
        return refuse(Check::Mismatch, "a single run's record carries session fields");
    }
    Ok(r)
}

/// Verifies a record against a stored exchange under any published version
/// (`record.CheckExchange`); a session call's place in its chain needs the chain around it.
pub fn check_exchange(req: &Request, resp: &Response) -> Result<Record, Refused> {
    check(req, resp, false)
}

/// What a caller has seen of a session's chain: the session's fingerprint, the last
/// call's sequence number and its record's digest ("" and 0 before the first call).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub fingerprint: String,
    pub sequence: u64,
    pub last: String,
}

impl Chain {
    /// The chain of a session before its first call.
    pub fn new(session_id: &str) -> Chain {
        Chain { fingerprint: session_fingerprint(session_id), sequence: 0, last: String::new() }
    }

    fn continues(&self, r: &Record) -> Result<(), Refused> {
        if r.session != self.fingerprint {
            return refuse(
                Check::Chain,
                format!("the record names session {}, the call was sent to {}", r.session, self.fingerprint),
            );
        }
        if r.sequence != self.sequence.wrapping_add(1) || r.previous_sha256 != self.last {
            return refuse(
                Check::Chain,
                format!(
                    "call {} after {:?}, the caller's last was call {}, {:?}",
                    r.sequence, r.previous_sha256, self.sequence, self.last
                ),
            );
        }
        Ok(())
    }

    /// Moves the chain past a record that continued it.
    pub fn advance(&mut self, r: &Record) {
        self.sequence = r.sequence;
        self.last.clone_from(&r.sha256);
    }
}

/// Verifies a session call's record against the request sent and the answer received,
/// and that it continues the chain the caller has seen (`record.CheckSessionCall`). A gap
/// means the daemon ran a call this caller did not make: someone else holds the session ID.
pub fn check_session_call(req: &Request, resp: &Response, chain: &Chain) -> Result<Record, Refused> {
    let r = check(req, resp, true)?;
    chain.continues(&r)?;
    Ok(r)
}

/// Verifies the record an unanswered session call's error carries
/// (`record.CheckUnanswered`): the current version, an error code and no result digest,
/// the digest of the request sent, its software rule, its own digest, its tier against the
/// call's floor, and its place in the chain. The call may have run.
pub fn check_unanswered(req: &Request, r: &Record, chain: &Chain) -> Result<Record, Refused> {
    let floor = floor_of(&req.minimum_isolation)?;
    let fields = readable(r.version, true)?;
    records_kind(req.payload.kind(), req.protocol, r.version)?;
    if r.unanswered.is_empty() {
        return refuse(Check::Mismatch, "an unanswered call's record states a result or no error code");
    }
    states_only(fields, r)?;
    let request = request_digest(req);
    if r.request_sha256 != request {
        return refuse(
            Check::Mismatch,
            format!("request digest {}, the request sent digests to {request}", r.request_sha256),
        );
    }
    let rule = &req.software_rule;
    if r.software_rule_id != software_rule_id(rule) || !software_rule_allows(rule, &r.software_identity) {
        return refuse(
            Check::Mismatch,
            "the record's software rule is not the request's, or its software is not in it",
        );
    }
    check_floor(&r.isolation, floor)?;
    chain.continues(r)?;
    Ok(r.clone())
}

/// Verifies the answer an attach returned for a lost call (`lost_answer`) against that call's
/// record `lost`, which the caller has already checked against its checkpoint and the request
/// digest it named (`record.CheckLostAnswer`): the answer carries exactly that record, a live
/// answered call's, and one result of a session call's kind whose digest is the record's,
/// stating the evidence the record states. The request is not at hand, only its digest.
pub fn check_lost_answer(resp: &Response, lost: &Record) -> Result<(), Refused> {
    let Some(rec) = resp.record.as_ref() else {
        return refuse(Check::NoRecord, "the lost call's answer carries no run record");
    };
    if rec != lost {
        return refuse(Check::Mismatch, "the lost call's answer carries another record than the lost call's");
    }
    let fields = readable(lost.version, true)?;
    if !lost.unanswered.is_empty() {
        return refuse(
            Check::Mismatch,
            format!("an answer came for a call whose record states it ended unanswered ({})", lost.unanswered),
        );
    }
    states_only(fields, lost)?;
    match &resp.result {
        RunResult::JavaScript(_) | RunResult::Project(_) | RunResult::Cell(_) => {}
        RunResult::Files(f) => {
            if let Some(why) = files_answer_problem(f, None) {
                return refuse(Check::Mismatch, why);
            }
        }
        RunResult::Module(_) | RunResult::None => {
            return refuse(Check::Mismatch, "the lost call's answer holds no result of a session call's kind");
        }
    }
    let got = result_digest(resp, lost.version);
    if lost.result_sha256 != got {
        return refuse(
            Check::Mismatch,
            format!("result digest {}, the lost call's answer digests to {got}", lost.result_sha256),
        );
    }
    let covers = |name: &str| fields.contains(&name);
    if lost.provider != resp.sandbox || lost.isolation != resp.isolation {
        return refuse(
            Check::Mismatch,
            format!(
                "the record names {} at {:?}, the answer {} at {:?}",
                lost.provider, lost.isolation, resp.sandbox, resp.isolation
            ),
        );
    }
    if lost.environment != resp.environment
        || (covers("instance") && lost.instance != resp.instance)
        || (covers("isolation_qualification") && lost.isolation_qualification != resp.isolation_qualification)
        || (covers("warm") && lost.warm != resp.warm)
        || (covers("daemon_version") && lost.daemon_version != resp.daemon_version)
        || lost.software_identity != resp.software_identity
    {
        return refuse(Check::Mismatch, "the lost call's answer states other evidence than its record");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
