//! Sessions: one sandbox kept for many calls, in which files a call writes persist for
//! later calls and no process a call starts outlives it (`docs/sessions.md`). Ported from
//! the Go client (`client/session.go`, `client/checkpoint.go`), which is the reference, and
//! the TypeScript client, which speaks the same JSON.
//!
//! What this client checks on a session, beyond what it checks on a single run:
//!
//! - **At open:** the ownership generation is 1, the fingerprint the daemon states is the
//!   SHA-256 of the session ID it returned, the floor and software rule it echoes are the
//!   ones sent, the tier meets the floor, and the selected software is in the rule. A
//!   session that fails any of these is closed and refused.
//! - **On every call:** the call carries the current ownership generation; its record is
//!   checked against the call sent and the answer received, and must continue the chain
//!   this client has seen (the session's fingerprint, the next sequence number, the last
//!   record's digest). A gap means a call this client did not make ran in the session.
//! - **A call that may have run but ended in an error** carries its record in an
//!   `UnansweredCall` detail; it is checked against the call and the chain and kept in the
//!   chain ([`Error::Unanswered`]). An error with neither the not-dispatched mark nor such a
//!   record stops the session: the call may have run and moved the daemon's chain, so every
//!   later call is refused here, before anything is sent ([`Error::Stopped`]).
//! - **At close:** the daemon's count of calls and its last record's digest must equal the
//!   chain this client saw, else some call it did not make ran.
//! - **On an attach from a checkpoint:** the answer must repeat the checkpoint exactly, with
//!   the generation one past it; across an explained gap, the lost call's record must check
//!   on its own and be the call the attach named, at the checkpoint's next place.
//!
//! The session ID is a capability: it is sent only to the daemon, and appears in no record,
//! no error and no `Debug` output.

use std::fmt;
use std::time::Duration;

use crate::answer::CallError;
use crate::client::{Checked, Client, Error};
use crate::json::{self, Value};
use crate::record::{
    Chain, Check, Refused, check_lost_answer, check_session_call, check_stored, check_unanswered, meets,
    request_digest, session_fingerprint, software_rule_allows, software_rule_id, valid_qualification,
    valid_software_identity, valid_trace_id, validate_software_rule,
};
use crate::sha256::{digest, hex, hmac};
use crate::tables::{CHECKPOINT_VERSION, FLOORS, LANGUAGES, MAX_SOFTWARE_IDENTITY_BYTES, PROTOCOL, RECORD_VERSION};
use crate::wire::{
    AttachAnswer, CloseAnswer, File, FilesOp, FilesResult, FilesRun, Head, Payload, Record, RepeatHint, Request,
    Response, RunResult, SessionInfo, SessionRunAnswer,
};
use crate::wire::{SoftwareRule, quote};

/// What an open asks for. Zero durations take the daemon's; a longer one is cut to it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenOptions {
    /// The floor for the whole session, "" for none; every call carries at least it.
    pub minimum_isolation: String,
    pub software_rule: SoftwareRule,
    pub lifetime_ms: u32,
    pub idle_timeout_ms: u32,
    /// The languages the session's cells will use: a hint for a daemon with a warm pool.
    pub languages: Vec<String>,
    /// The end user the session is for, for a daemon's per-owner cap. It never leaves this
    /// process: the daemon gets a digest keyed by the client's token ([`owner_digest`]).
    pub owner: Option<String>,
    /// A waiting pool sandbox or nothing: with none, the open is refused, not dispatched.
    pub warm_only: bool,
    /// Asks the daemon to keep no call's answer, so an attach across a lost call returns its
    /// record alone. By default the daemon keeps the last answer in memory, dropped when the
    /// next call starts and above its own cap not kept at all.
    pub keep_no_answer: bool,
    /// Asks for the repeat hint: when the session makes the same call with the same result
    /// several times in a row, the answer says so ([`Session::last_repeat_hint`]). Advice only,
    /// and off unless the operator enabled it on the daemon, which ignores the ask otherwise:
    /// [`Session::repeat_hint_after`] is 0 then.
    pub repeat_hint: bool,
    pub trace_id: String,
}

/// What an attach may name beyond its checkpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachOptions {
    /// The request digest of the call the application believes ran after the checkpoint
    /// with no answer reaching it ([`Session::lost_request_sha256`]), or "" for none.
    pub lost_request_sha256: String,
    pub trace_id: String,
}

/// Why a session ended, once an answer said so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    /// One of `tables::SESSION_END_NAMES` (never "open"), or "unknown".
    pub reason: String,
    pub detail: String,
}

/// What the daemon states at close: the calls it executed and the last one's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The fingerprint.
    pub session: String,
    pub calls: u64,
    pub last_record_sha256: String,
    /// Why the session ended: "closed" for this close, or an earlier end; "unknown" when
    /// the daemon's close names none.
    pub ended: String,
}

/// What an application saves, in a store only it can write, so another process can carry on
/// with a session ([`Client::attach_session`]). It holds no secret: it is the session's public
/// chain head and the policy the session stated at open. Its JSON form ([`Checkpoint::to_json`])
/// is the one every official client reads and writes.
///
/// Anyone holding the caller's credential and a checkpoint (or the session's run records,
/// which carry the fingerprint and the head) can take the session over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u32,
    /// The application's own name for the daemon ([`Client::with_daemon_name`]), never a URL.
    pub daemon: String,
    /// The fingerprint: the SHA-256 of the session ID, 64 lowercase hex digits.
    pub session: String,
    pub generation: u64,
    pub calls: u64,
    pub last_record_sha256: String,
    pub provider: String,
    pub isolation: String,
    pub isolation_qualification: String,
    pub software_identity: String,
    /// The floor sent at open, as the daemon echoed it; "" for none.
    pub open_floor: String,
    /// The ID of the software rule sent at open, "" for none.
    pub open_rule: String,
    pub expires_unix_ms: i64,
    pub idle_timeout_ms: u32,
    /// The request digest of the lost call the session was recovering from when the
    /// checkpoint was saved ([`Session::lost_call`]), "" when it was not recovering. A session
    /// attached from such a checkpoint is recovering too: every call is refused before it is
    /// sent until [`Session::resolve_lost_call`]. It knows the lost call by this digest alone.
    pub recovering_request_sha256: String,
}

/// The digest an owner is sent as: hex(HMAC-SHA256(key = SHA-256("plimsoll session owner
/// key v2\n" + token), message = "plimsoll session owner v2\n" + owner)), the same in every
/// official client, so the processes of one app agree on a user.
pub fn owner_digest(token: &str, owner: &str) -> String {
    let key = digest(format!("plimsoll session owner key v2\n{token}").as_bytes());
    hex(&hmac(&key, format!("plimsoll session owner v2\n{owner}").as_bytes()))
}

/// A daemon name: 1 to 64 of `[A-Za-z0-9._-]` (`tables::DAEMON_NAME_PATTERN`).
pub(crate) fn valid_daemon_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A floor's place, weakest first; None for anything but the four floors.
fn floor_rank(s: &str) -> Option<usize> {
    FLOORS.iter().position(|f| *f == s)
}

/// A software rule's ID as a checkpoint states it (`tables::SOFTWARE_RULE_ID_PATTERN`).
fn valid_rule_id(s: &str) -> bool {
    if let Some(id) = s.strip_prefix("exact:") {
        return id.len() <= MAX_SOFTWARE_IDENTITY_BYTES && valid_software_identity(id);
    }
    s.strip_prefix("approved:sha256:").is_some_and(hex64)
}

/// The rule a session call carries: the intersection of the session's rule and the call's,
/// so neither can be weakened (`sandbox.MergeSoftwareRules`).
fn merge_rules(session: &SoftwareRule, call: &SoftwareRule) -> Result<SoftwareRule, String> {
    validate_software_rule(session)?;
    validate_software_rule(call)?;
    if session.mode.is_empty() {
        return Ok(call.clone());
    }
    if call.mode.is_empty() {
        return Ok(session.clone());
    }
    let ids: Vec<String> = session.identities.iter().filter(|id| call.identities.contains(id)).cloned().collect();
    if ids.is_empty() {
        return Err("the call's software rule shares no identity with the session's".into());
    }
    let mode = if ids.len() == 1 { "exact" } else { "approved" };
    Ok(SoftwareRule { mode: mode.into(), identities: ids })
}

fn usage<T>(why: impl Into<String>) -> Result<T, Error> {
    Err(Error::Usage(why.into()))
}

fn refused(check: Check, why: impl Into<String>) -> Error {
    Error::Record(Refused { check, why: why.into() })
}

/// The longest the close of a session refused at its open may take (Go:
/// `rejectedCloseBudget`), within the client's own timeout.
const REJECTED_CLOSE_BUDGET: Duration = Duration::from_secs(10);

/// The keys of a checkpoint's JSON form, in the order every official client writes them.
const CHECKPOINT_KEYS: [&str; 15] = [
    "version",
    "daemon",
    "session",
    "generation",
    "calls",
    "last_record_sha256",
    "provider",
    "isolation",
    "isolation_qualification",
    "software_identity",
    "open_floor",
    "open_rule",
    "expires_unix_ms",
    "idle_timeout_ms",
    "recovering_request_sha256",
];

/// A checkpoint's whole-number member: a JSON number of digits alone (a leading minus
/// allowed), in range for `T`.
fn number<T: std::str::FromStr>(v: &Value, k: &str) -> Result<T, String> {
    match v.get(k) {
        Some(Value::Number(s)) if s.bytes().enumerate().all(|(i, c)| c.is_ascii_digit() || (i == 0 && c == b'-')) => {
            s.parse().map_err(|_| format!("{k} is out of range"))
        }
        _ => Err(format!("{k} is not a whole number")),
    }
}

impl Checkpoint {
    /// What is wrong with the checkpoint, or Ok when this client can attach with it
    /// (`client.Checkpoint.Validate`).
    pub fn validate(&self) -> Result<(), String> {
        let bad = |what: &str| Err(what.to_owned());
        if self.version != CHECKPOINT_VERSION {
            return bad("unknown version");
        }
        if !valid_daemon_name(&self.daemon) {
            return bad("the daemon name is not 1 to 64 of [A-Za-z0-9._-]");
        }
        if !hex64(&self.session) {
            return bad("the fingerprint is not 64 lowercase hex digits");
        }
        if self.generation == 0 {
            return bad("the generation is zero");
        }
        if (self.calls == 0) != self.last_record_sha256.is_empty()
            || (self.calls > 0 && !hex64(&self.last_record_sha256))
        {
            return bad("the last record does not match the count of calls");
        }
        if self.provider.is_empty() || self.provider.len() > 256 {
            return bad("the provider is empty or malformed");
        }
        let Some(tier) = floor_rank(&self.isolation) else { return bad("the tier is not one a session runs at") };
        if !valid_qualification(&self.isolation_qualification) {
            return bad("the isolation qualification is malformed");
        }
        if !self.software_identity.is_empty() && !valid_software_identity(&self.software_identity) {
            return bad("the software identity is malformed");
        }
        if !self.open_floor.is_empty() {
            let Some(floor) = floor_rank(&self.open_floor) else { return bad("the open floor is not a tier") };
            if tier < floor {
                return bad("the tier is below the open floor");
            }
        }
        if !self.open_rule.is_empty() && !valid_rule_id(&self.open_rule) {
            return bad("the open rule is not a software rule's ID");
        }
        if self.expires_unix_ms <= 0 {
            return bad("the expiry is not a positive time");
        }
        if !self.recovering_request_sha256.is_empty() && (!hex64(&self.recovering_request_sha256) || self.calls == 0) {
            return bad("the lost call it recovers from is not a request digest of a call the session ran");
        }
        Ok(())
    }

    /// The JSON form every official client reads: `snake_case` keys, every one present, the
    /// generation and the count as decimal strings (a JavaScript number cannot hold every
    /// 64-bit number). Refused when the checkpoint does not validate.
    pub fn to_json(&self) -> Result<String, Error> {
        self.validate().map_err(|p| Error::Usage(format!("invalid session checkpoint: {p}")))?;
        Ok(format!(
            "{{\"version\":{},\"daemon\":{},\"session\":{},\"generation\":\"{}\",\"calls\":\"{}\",\
             \"last_record_sha256\":{},\"provider\":{},\"isolation\":{},\"isolation_qualification\":{},\
             \"software_identity\":{},\"open_floor\":{},\"open_rule\":{},\"expires_unix_ms\":{},\
             \"idle_timeout_ms\":{},\"recovering_request_sha256\":{}}}",
            self.version,
            quote(&self.daemon),
            quote(&self.session),
            self.generation,
            self.calls,
            quote(&self.last_record_sha256),
            quote(&self.provider),
            quote(&self.isolation),
            quote(&self.isolation_qualification),
            quote(&self.software_identity),
            quote(&self.open_floor),
            quote(&self.open_rule),
            self.expires_unix_ms,
            self.idle_timeout_ms,
            quote(&self.recovering_request_sha256),
        ))
    }

    /// Reads the JSON form: one object holding every key and no other, nothing after it, the
    /// generation and the count as decimal strings with no leading zero, the other numbers as
    /// JSON numbers; then validates it.
    pub fn parse(text: &str) -> Result<Checkpoint, Error> {
        let invalid = |p: String| Error::Usage(format!("invalid session checkpoint: {p}"));
        let v = json::parse(text).map_err(|e| invalid(e.to_string()))?;
        let Value::Object(members) = &v else { return Err(invalid("not an object".into())) };
        if members.len() != CHECKPOINT_KEYS.len() || CHECKPOINT_KEYS.iter().any(|k| v.get(k).is_none()) {
            return Err(invalid("the object does not hold exactly the checkpoint's keys".into()));
        }
        let text = |k: &str| match v.get(k) {
            Some(Value::String(s)) => Ok(s.clone()),
            _ => Err(invalid(format!("{k} is not a string"))),
        };
        let decimal = |k: &str| -> Result<u64, Error> {
            let s = text(k)?;
            if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|c| c.is_ascii_digit()) {
                return Err(invalid(format!("{k} is not a decimal string with no leading zero")));
            }
            s.parse().map_err(|_| invalid(format!("{k} is out of range")))
        };
        let cp = Checkpoint {
            version: number(&v, "version").map_err(invalid)?,
            daemon: text("daemon")?,
            session: text("session")?,
            generation: decimal("generation")?,
            calls: decimal("calls")?,
            last_record_sha256: text("last_record_sha256")?,
            provider: text("provider")?,
            isolation: text("isolation")?,
            isolation_qualification: text("isolation_qualification")?,
            software_identity: text("software_identity")?,
            open_floor: text("open_floor")?,
            open_rule: text("open_rule")?,
            expires_unix_ms: number(&v, "expires_unix_ms").map_err(invalid)?,
            idle_timeout_ms: number(&v, "idle_timeout_ms").map_err(invalid)?,
            recovering_request_sha256: text("recovering_request_sha256")?,
        };
        cp.validate().map_err(invalid)?;
        Ok(cp)
    }
}

/// The call a session is recovering from: one sent once whose answer reached no worker.
#[derive(Clone, Debug, PartialEq)]
pub struct LostCall {
    /// The call's request digest.
    pub request_sha256: String,
    /// The call's record, checked on its own and against the checkpoint it follows; None on a
    /// session attached from a checkpoint saved while recovering, which has the digest alone.
    /// A result digest says the daemon answered the call (not that it ran to its end); an
    /// unanswered code says it may have done none, part or all of its work.
    pub record: Option<Record>,
    /// The call's answer, when the daemon kept it and it checked against the record: its
    /// result digest is the record's. None when the daemon kept none.
    pub answer: Option<Response>,
}

/// Where a file call's paths resolve from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilesScope {
    /// The session's work folder, confined to it.
    Work,
    /// The sandbox's own file system.
    Sandbox,
}

impl FilesScope {
    fn number(self) -> i32 {
        match self {
            FilesScope::Work => 1,
            FilesScope::Sandbox => 2,
        }
    }
}

/// A file call's answer whose record checked: the result, and the record that is in the
/// session's chain.
#[derive(Debug, Clone)]
pub struct FilesChecked {
    pub(crate) result: FilesResult,
    pub(crate) record: Record,
}

impl FilesChecked {
    /// The file call's result.
    pub fn result(&self) -> &FilesResult {
        &self.result
    }

    /// The call's run record, as checked and now in the session's chain.
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// The result and its record, taken apart.
    pub fn into_parts(self) -> (FilesResult, Record) {
        (self.result, self.record)
    }
}

/// An open session. Calls take `&mut self`, so they are serialized here as the daemon
/// serializes them, and the chain this client tracks follows the daemon's.
pub struct Session {
    client: Client,
    // A capability: sent to the daemon and nowhere else.
    id: String,
    generation: u64,
    // The provider, tier, sentence and software the daemon stated at open, which an
    // unanswered call's record must repeat.
    provider: String,
    isolation: String,
    qualification: String,
    identity: String,
    // The rule and floor given at open, which every call carries and a checkpoint states.
    rule: SoftwareRule,
    floor: String,
    expires_unix_ms: i64,
    idle_timeout_ms: u32,
    // What the open stated of the session's files: its work folder and the scopes it takes
    // file calls in. Informational: the daemon refuses a call in a scope it does not take.
    work_dir: String,
    file_scopes: Vec<i32>,
    // The streak at which the daemon gives the repeat hint, 0 for none, and the hint the last
    // answered call carried.
    repeat_hint_after: u32,
    repeat_hint: Option<RepeatHint>,
    chain: Chain,
    // The lost call this session is recovering from, set by an attach across an explained
    // gap or from a checkpoint saved while recovering: while it is set every call is refused
    // before anything is sent, until `resolve_lost_call`.
    recovering: Option<LostCall>,
    // The record of a call lost since a checkpoint that was recovering already.
    lost_while_recovering: Option<Record>,
    end: Option<Ended>,
    // Why this client sends nothing more; stale when another worker owns the session.
    stopped: Option<String>,
    stale: bool,
    // The request digest of the call after which the session stopped with no answer this
    // client could check: the call an attach may name as lost.
    lost_request: String,
    // The daemon's statement at close and, when it does not match the chain, why.
    closed: Option<(Summary, Option<Refused>)>,
}

impl fmt::Debug for Session {
    // No session ID: it is a capability.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("fingerprint", &self.chain.fingerprint)
            .field("generation", &self.generation)
            .field("provider", &self.provider)
            .field("isolation", &self.isolation)
            .field("calls", &self.chain.sequence)
            .field("last_record_sha256", &self.chain.last)
            .field("ended", &self.end)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Opens a session, and returns it once the daemon's answer states what was asked for.
    pub fn open_session(&self, opts: &OpenOptions) -> Result<Session, Error> {
        if !opts.trace_id.is_empty() && !valid_trace_id(&opts.trace_id) {
            return usage("the trace ID is outside [A-Za-z0-9._:-]{1,64}");
        }
        validate_software_rule(&opts.software_rule).map_err(Error::Usage)?;
        if !opts.minimum_isolation.is_empty() && floor_rank(&opts.minimum_isolation).is_none() {
            return usage(format!("{:?} is not a floor (process, container, kernel or vm)", opts.minimum_isolation));
        }
        let mut languages: Vec<&str> = Vec::new();
        for l in &opts.languages {
            if !LANGUAGES.contains(&l.as_str()) {
                return usage(format!("unknown language {l:?} in the hint"));
            }
            if !languages.contains(&l.as_str()) {
                languages.push(l);
            }
        }
        // An empty owner sent as none would escape the daemon's per-owner cap without a word.
        if opts.owner.as_deref() == Some("") {
            return usage("the owner must be a nonempty string, or None for none");
        }
        let mut parts = vec![format!("\"protocol\":{PROTOCOL}")];
        if !opts.minimum_isolation.is_empty() {
            parts.push(format!("\"minimumIsolation\":{}", quote(&opts.minimum_isolation)));
        }
        if !opts.trace_id.is_empty() {
            parts.push(format!("\"traceId\":{}", quote(&opts.trace_id)));
        }
        if opts.lifetime_ms != 0 {
            parts.push(format!("\"lifetimeMs\":{}", opts.lifetime_ms));
        }
        if opts.idle_timeout_ms != 0 {
            parts.push(format!("\"idleTimeoutMs\":{}", opts.idle_timeout_ms));
        }
        if !opts.software_rule.mode.is_empty() {
            let ids: Vec<String> = opts.software_rule.identities.iter().map(|s| quote(s)).collect();
            parts.push(format!(
                "\"softwareRule\":{{\"mode\":{},\"identities\":[{}]}}",
                quote(&opts.software_rule.mode),
                ids.join(",")
            ));
        }
        if !languages.is_empty() {
            let ls: Vec<String> = languages.iter().map(|s| quote(s)).collect();
            parts.push(format!("\"languages\":[{}]", ls.join(",")));
        }
        if let Some(owner) = &opts.owner {
            parts.push(format!("\"owner\":{}", quote(&owner_digest(self.token.as_deref().unwrap_or(""), owner))));
        }
        if opts.warm_only {
            parts.push("\"warmOnly\":true".into());
        }
        if opts.keep_no_answer {
            parts.push("\"keepNoAnswer\":true".into());
        }
        if opts.repeat_hint {
            parts.push("\"repeatHint\":true".into());
        }
        let v = self.call("OpenSession", &format!("{{{}}}", parts.join(",")))?;
        // An answer that cannot be read names no session this client could close.
        let info = SessionInfo::from_json(&v)?;
        let mut s = Session::new(self.clone(), &info, opts.software_rule.clone(), opts.minimum_isolation.clone());
        if opts.repeat_hint {
            s.repeat_hint_after = info.repeat_hint_after;
        }
        let problem = if info.generation != 1 {
            Some(refused(Check::Chain, "the daemon's answer to the open states an ownership generation other than 1"))
        } else if info.session != session_fingerprint(&info.session_id) {
            Some(refused(Check::Chain, "the daemon's session fingerprint does not match its session ID"))
        } else if info.minimum_isolation != opts.minimum_isolation
            || validate_software_rule(&info.software_rule).is_err()
            || software_rule_id(&info.software_rule) != software_rule_id(&opts.software_rule)
        {
            // The floor and rule the daemon keeps are what an attach answer repeats and a
            // checkpoint states, so they must be the ones sent.
            Some(refused(
                Check::Chain,
                "the daemon's answer to the open states another floor or software rule than the open sent",
            ))
        } else if !opts.minimum_isolation.is_empty() && !meets(&info.isolation, &opts.minimum_isolation) {
            Some(refused(
                Check::Floor,
                format!("the session opened at {:?}, below the requested {}", info.isolation, opts.minimum_isolation),
            ))
        } else if !software_rule_allows(&opts.software_rule, &info.software_identity) {
            Some(refused(Check::Mismatch, "the session's selected software is outside the requested rule"))
        } else {
            None
        };
        if let Some(e) = problem {
            // The session exists on the daemon either way, and nothing else holds its ID.
            // Every daemon opens at generation 1, so that is what its close carries.
            s.generation = 1;
            s.close_rejected();
            return Err(e);
        }
        Ok(s)
    }

    /// Takes over the session `cp` names and carries its chain on from cp's head: the daemon
    /// raises the session's ownership generation by one, and every call or close a worker
    /// holding an older one sends is refused before it runs (`CallError::stale_owner`).
    ///
    /// Refused here, sending nothing, when cp does not validate or names another daemon than
    /// this client's ([`Client::with_daemon_name`]). The daemon refuses a checkpoint that is
    /// not its head as `CallError::checkpoint_mismatch`, and an unknown, ended or another
    /// caller's session as `not_found`. An answer that does not repeat cp exactly is refused
    /// and the session is left as it is: a bad answer gives this client no right to close a
    /// session another worker may be using. A transport failure is returned as it is and
    /// never retried: the daemon may have raised the generation.
    pub fn attach_session(&self, cp: &Checkpoint, opts: &AttachOptions) -> Result<Session, Error> {
        cp.validate().map_err(|p| Error::Usage(format!("invalid session checkpoint: {p}")))?;
        let lost = opts.lost_request_sha256.as_str();
        if !lost.is_empty() && !hex64(lost) {
            return usage("the lost call's request digest is not 64 lowercase hex digits");
        }
        if self.daemon_name.as_deref() != Some(cp.daemon.as_str()) {
            return usage(format!(
                "the checkpoint names the daemon {:?}, this client is {:?}",
                cp.daemon, self.daemon_name
            ));
        }
        if !opts.trace_id.is_empty() && !valid_trace_id(&opts.trace_id) {
            return usage("the trace ID is outside [A-Za-z0-9._:-]{1,64}");
        }
        let head =
            Head { generation: cp.generation, calls: cp.calls, last_record_sha256: cp.last_record_sha256.clone() };
        let mut parts = vec![
            format!("\"protocol\":{PROTOCOL}"),
            format!("\"session\":{}", quote(&cp.session)),
            format!("\"checkpoint\":{}", head.to_json()),
        ];
        if !opts.trace_id.is_empty() {
            parts.push(format!("\"traceId\":{}", quote(&opts.trace_id)));
        }
        if !lost.is_empty() {
            parts.push(format!("\"lostRequestSha256\":{}", quote(lost)));
        }
        let v = self.call("AttachSession", &format!("{{{}}}", parts.join(",")))?;
        let answer = AttachAnswer::from_json(&v)?;
        self.attached(cp, lost, answer).map_err(|why| {
            refused(Check::Chain, format!("the daemon's answer to the attach {why}; the session was left as it is"))
        })
    }

    /// The attached session, once the answer repeats the checkpoint exactly, or carries the
    /// record of the lost call at the checkpoint's next place and a head after it.
    fn attached(&self, cp: &Checkpoint, named: &str, a: AttachAnswer) -> Result<Session, String> {
        if a.lost_answer.is_some() && a.lost_record.is_none() {
            return Err("carries a lost call's answer without the lost call's record".into());
        }
        let lost = a.lost_record.map(|r| lost_record(cp, named, r)).transpose()?;
        let mut recovering = (!cp.recovering_request_sha256.is_empty()).then(|| LostCall {
            request_sha256: cp.recovering_request_sha256.clone(),
            record: None,
            answer: None,
        });
        let (chain_calls, chain_last) = match &lost {
            Some(r) => {
                let answer = a
                    .lost_answer
                    .map(|resp| {
                        check_lost_answer(&resp, r).map(|()| resp).map_err(|e| {
                            format!("carries a lost call's answer that does not check against its record ({})", e.why)
                        })
                    })
                    .transpose()?;
                if recovering.is_none() {
                    recovering =
                        Some(LostCall { request_sha256: r.request_sha256.clone(), record: Some(r.clone()), answer });
                }
                (r.sequence, r.sha256.clone())
            }
            None => (cp.calls, cp.last_record_sha256.clone()),
        };
        let (Some(info), Some(head)) = (a.info, a.head) else {
            return Err("lacks the session or its checkpoint".into());
        };
        if info.session != cp.session || session_fingerprint(&info.session_id) != cp.session {
            return Err("names another session, or a session ID whose SHA-256 is not the fingerprint".into());
        }
        if info.generation == 0
            || cp.generation.checked_add(1) != Some(info.generation)
            || head.generation != info.generation
        {
            return Err("states a generation other than one past the checkpoint's".into());
        }
        if head.calls != chain_calls || head.last_record_sha256 != chain_last {
            return Err(
                "states another chain head than the checkpoint's (or, across an explained gap, than the lost call's)"
                    .into(),
            );
        }
        if info.sandbox != cp.provider
            || info.isolation != cp.isolation
            || info.isolation_qualification != cp.isolation_qualification
            || info.software_identity != cp.software_identity
        {
            return Err(
                "states another provider, tier, qualification or software than the session stated at open".into()
            );
        }
        if info.minimum_isolation != cp.open_floor
            || validate_software_rule(&info.software_rule).is_err()
            || software_rule_id(&info.software_rule) != cp.open_rule
        {
            return Err("states another floor or software rule than the session was opened with".into());
        }
        if info.expires_unix_ms != cp.expires_unix_ms || info.idle_timeout_ms != cp.idle_timeout_ms {
            return Err("states another lifetime or idle timeout than the session's".into());
        }
        let mut s = Session::new(self.clone(), &info, info.software_rule.clone(), cp.open_floor.clone());
        s.generation = info.generation;
        s.chain.sequence = chain_calls;
        s.chain.last = chain_last;
        // The checkpoint was recovering already, so a call lost since is one sent while
        // recovering: the session still recovers from the earlier lost call.
        if !cp.recovering_request_sha256.is_empty() {
            s.lost_while_recovering = lost;
        }
        s.recovering = recovering;
        Ok(s)
    }
}

/// The record an attach answer returns for the call the attach named (`lost`), once it is a
/// live record that checks on its own, of the session cp names, at cp's next place in the
/// chain, carrying the named request digest and the evidence the session stated at open.
pub fn lost_record(cp: &Checkpoint, lost: &str, r: Record) -> Result<Record, String> {
    if lost.is_empty() {
        return Err("carries a lost call's record, but the attach named no lost call".into());
    }
    if r.version != RECORD_VERSION {
        return Err(format!(
            "carries a lost call's record of version {}, not the live version {RECORD_VERSION}",
            r.version
        ));
    }
    check_stored(&r).map_err(|e| format!("carries a lost call's record that does not check: {}", e.why))?;
    if r.session != cp.session
        || cp.calls == u64::MAX
        || r.sequence != cp.calls + 1
        || r.previous_sha256 != cp.last_record_sha256
    {
        return Err("carries a lost call's record that is not the checkpoint's next call".into());
    }
    if r.request_sha256 != lost {
        return Err("carries the record of another call than the one the attach named".into());
    }
    if r.provider != cp.provider
        || r.isolation != cp.isolation
        || r.software_identity != cp.software_identity
        || r.isolation_qualification != cp.isolation_qualification
    {
        return Err("carries a lost call's record stating other evidence than the session stated at open".into());
    }
    Ok(r)
}

impl Session {
    fn new(client: Client, info: &SessionInfo, rule: SoftwareRule, floor: String) -> Session {
        Session {
            client,
            id: info.session_id.clone(),
            generation: info.generation,
            provider: info.sandbox.clone(),
            isolation: info.isolation.clone(),
            qualification: info.isolation_qualification.clone(),
            identity: info.software_identity.clone(),
            rule,
            floor,
            expires_unix_ms: info.expires_unix_ms,
            idle_timeout_ms: info.idle_timeout_ms,
            work_dir: info.work_dir.clone(),
            file_scopes: info.file_scopes.clone(),
            repeat_hint_after: 0,
            repeat_hint: None,
            chain: Chain { fingerprint: info.session.clone(), sequence: 0, last: String::new() },
            recovering: None,
            lost_while_recovering: None,
            end: None,
            stopped: None,
            stale: false,
            lost_request: String::new(),
            closed: None,
        }
    }

    /// The SHA-256 of the session ID, as the session's records carry it.
    pub fn fingerprint(&self) -> &str {
        &self.chain.fingerprint
    }

    /// The ownership generation every call and close carries.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The provider the daemon stated at open.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The tier the daemon measured when the session opened.
    pub fn isolation(&self) -> &str {
        &self.isolation
    }

    /// The sentence the daemon stated beside that tier at open, "" for none.
    pub fn isolation_qualification(&self) -> &str {
        &self.qualification
    }

    /// The selected software the daemon stated at open.
    pub fn software_identity(&self) -> &str {
        &self.identity
    }

    pub fn expires_unix_ms(&self) -> i64 {
        self.expires_unix_ms
    }

    pub fn idle_timeout_ms(&self) -> u32 {
        self.idle_timeout_ms
    }

    /// The calls this client has seen executed, and the last one's record digest.
    pub fn chain(&self) -> (u64, &str) {
        (self.chain.sequence, &self.chain.last)
    }

    /// The session's end, once an answer reported it.
    pub fn ended(&self) -> Option<&Ended> {
        self.end.as_ref()
    }

    /// Why this client sends nothing more on the session, or None while it is usable.
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }

    /// The request digest of the call after which this session stopped with no answer it
    /// could check, or "": the call that may have run, for another worker's attach to name
    /// with a checkpoint saved before it.
    pub fn lost_request_sha256(&self) -> &str {
        &self.lost_request
    }

    /// The call this session is recovering from, or None: after an attach across an explained
    /// gap, or from a checkpoint saved while recovering, until [`Session::resolve_lost_call`].
    /// While it is Some every call is refused before it is sent ([`Error::Recovering`]).
    pub fn lost_call(&self) -> Option<&LostCall> {
        self.recovering.as_ref()
    }

    /// The record of a call sent while the session was recovering whose answer was lost
    /// before this worker attached, checked, or None. It does not end the recovering.
    pub fn lost_while_recovering(&self) -> Option<&Record> {
        self.lost_while_recovering.as_ref()
    }

    /// Ends the recovering state: the application has read the lost call
    /// ([`Session::lost_call`]: its record and, when the daemon kept it, its checked answer)
    /// and decided what to do about it. Copying the head does not resolve it. On a session
    /// that is not recovering it does nothing.
    pub fn resolve_lost_call(&mut self) {
        self.recovering = None;
    }

    /// What the daemon stated at close, once it answered one.
    pub fn closed_summary(&self) -> Option<&Summary> {
        self.closed.as_ref().map(|(s, _)| s)
    }

    fn stop_after(&mut self, digest: &str, why: &str) {
        if self.stopped.is_none() {
            digest.clone_into(&mut self.lost_request);
            self.stopped = Some(format!(
                "an earlier call of this session ended without an answer this client could check, and may have run ({why}); open a new session"
            ));
        }
    }

    fn stop_head_mismatch(&mut self, daemon: &Head, why: &str) {
        if self.stopped.is_none() {
            self.stopped = Some(format!(
                "the session's head on the daemon is not this client's: the daemon's is call {} ending {:?}, this client sent call {} ending {:?} ({why}); open a new session",
                daemon.calls, daemon.last_record_sha256, self.chain.sequence, self.chain.last
            ));
        }
    }

    fn stop_stale(&mut self) {
        self.stale = true;
        if self.stopped.is_none() {
            self.stopped = Some("another worker attached the session; this worker must not use it again".into());
        }
    }

    /// Runs a snippet in the session.
    pub fn run_javascript(&mut self, code: &str) -> Result<Checked, Error> {
        self.call(&Request {
            payload: Payload::JavaScript { code: code.into(), grant_profile: String::new() },
            ..Request::default()
        })
    }

    /// Runs a project in the session; its files persist for later calls.
    pub fn run_project(&mut self, files: Vec<File>, steps: Vec<String>) -> Result<Checked, Error> {
        self.call(&Request {
            payload: Payload::Project { grant_profile: String::new(), files, steps, artifacts: Vec::new() },
            ..Request::default()
        })
    }

    /// Runs code in the session's interpreter for `language`, which keeps what earlier cells
    /// defined unless the result says a fresh one started.
    pub fn run_cell(&mut self, language: &str, code: &str) -> Result<Checked, Error> {
        self.call(&Request {
            payload: Payload::Cell { language: language.into(), code: code.into(), files: Vec::new() },
            ..Request::default()
        })
    }

    /// Carries out one operation on the session's files, inside its sandbox, as the guest's
    /// own user: a session call like any other, in the chain, its record checked against the
    /// request sent, the operation included. Paths and contents are bytes end to end. A file
    /// that is not there is an answered result (`error` 1, not found), not an `Err`. A
    /// session whose provider takes no file calls, or none in `scope`, is refused by the
    /// daemon, not dispatched.
    pub fn run_files(&mut self, scope: FilesScope, op: FilesOp) -> Result<FilesChecked, Error> {
        self.run_files_traced(scope, op, "")
    }

    /// [`Session::run_files`] with a trace ID, the caller's own join key for its log ("" for
    /// none).
    pub fn run_files_traced(&mut self, scope: FilesScope, op: FilesOp, trace_id: &str) -> Result<FilesChecked, Error> {
        let checked = self.call(&Request {
            payload: Payload::Files(FilesRun { scope: scope.number(), op }),
            trace_id: trace_id.into(),
            ..Request::default()
        })?;
        match &checked.response.result {
            RunResult::Files(result) => Ok(FilesChecked { result: result.clone(), record: checked.record }),
            _ => Err(Error::Malformed("the file call's answer carries no file result".into())),
        }
    }

    /// The scopes (1 work, 2 sandbox) the open stated the session takes file calls in; empty
    /// when it takes none.
    pub fn file_scopes(&self) -> &[i32] {
        &self.file_scopes
    }

    /// The streak at which the daemon gives this session the repeat hint, 0 when the session
    /// has none: the open did not ask, or the operator has not enabled it on the daemon.
    pub fn repeat_hint_after(&self) -> u32 {
        self.repeat_hint_after
    }

    /// The repeat hint the last answered call carried, or `None`. Advice: the run it came with
    /// is whole without it.
    pub fn last_repeat_hint(&self) -> Option<&RepeatHint> {
        self.repeat_hint.as_ref()
    }

    /// The absolute path of the session's work folder as the open stated it, "" when it
    /// stated none.
    pub fn work_dir(&self) -> &str {
        &self.work_dir
    }

    /// Sends one call (a snippet, a project, a cell or a file call) and returns its answer once its
    /// record checks and continues the chain. The call carries the session's floor unless it
    /// asks for a stronger one, the intersection of the session's software rule and its own,
    /// this client's protocol number and the session's head.
    pub fn call(&mut self, req: &Request) -> Result<Checked, Error> {
        if let Some(why) = &self.stopped {
            return Err(Error::Stopped(why.clone()));
        }
        if self.closed.is_some() {
            return Err(Error::Stopped("this client closed the session".into()));
        }
        if req.session_id.is_some() {
            return usage("leave session_id empty: the session fills it in");
        }
        if matches!(req.payload, Payload::None | Payload::Module { .. }) {
            return usage("only snippets, projects, cells and file calls run in a session");
        }
        // A session recovering from a lost call sends nothing until the application has
        // resolved it: every call is refused here, whatever it is.
        if self.recovering.is_some() {
            return Err(Error::Recovering);
        }
        // Go's own checks on the call as asked (sandbox.Validate*), before its floor and
        // rule are joined with the session's.
        crate::validate::request(req).map_err(Error::Usage)?;
        if !req.trace_id.is_empty() && !valid_trace_id(&req.trace_id) {
            return usage("the trace ID is outside [A-Za-z0-9._:-]{1,64}");
        }
        let rule = merge_rules(&self.rule, &req.software_rule).map_err(Error::Usage)?;
        let floor = match (floor_rank(&self.floor), req.minimum_isolation.as_str()) {
            (_, "") => self.floor.clone(),
            (_, f) if floor_rank(f).is_none() => {
                return usage(format!("{f:?} is not a floor (process, container, kernel or vm)"));
            }
            (Some(open), f) if floor_rank(f) < Some(open) => self.floor.clone(),
            (_, f) => f.to_owned(),
        };
        let sent = Request {
            protocol: PROTOCOL,
            minimum_isolation: floor,
            software_rule: rule,
            session_id: Some(self.id.clone()),
            // The head the call expects it to run on: calls are serialized here, so it is
            // the one the call before left.
            head: Some(Head {
                generation: self.generation,
                calls: self.chain.sequence,
                last_record_sha256: self.chain.last.clone(),
            }),
            ..req.clone()
        };
        let digest = request_digest(&sent);
        match self.client.call("SessionRun", &sent.to_json()) {
            // Nothing was sent, so nothing moved.
            Err(e @ (Error::NotSent(_) | Error::Usage(_))) => Err(e),
            Err(Error::Call(e)) => Err(self.refused_call(&sent, &digest, e)),
            Err(e) => {
                self.stop_after(&digest, &e.to_string());
                Err(e)
            }
            Ok(v) => self.answered(&sent, &digest, &v),
        }
    }

    /// An error answer to a call: a refusal marked not dispatched leaves the chain as it
    /// was; anything else may have run, and is kept in the chain only with a record that
    /// checks.
    fn refused_call(&mut self, sent: &Request, digest: &str, e: CallError) -> Error {
        if let Some(reason) = &e.session_ended {
            self.end = Some(Ended { reason: reason.clone(), detail: String::new() });
        }
        if e.not_dispatched.is_some() {
            if e.stale_owner() {
                self.stop_stale();
            } else if let Some(head) = e.head_mismatch() {
                // In the daemon's own word, its chain holds a call this client did not send:
                // the refusal's text goes into the stop, so the stop is this client's.
                self.stop_head_mismatch(head, &e.message);
            }
            return Error::Call(e);
        }
        let Some(rec) = e.unanswered.clone() else {
            self.stop_after(digest, &e.to_string());
            return Error::Call(e);
        };
        let checked = check_unanswered(sent, &rec, &self.chain).and_then(|r| {
            // With no answer to compare it with, the record's evidence must be what the
            // session stated at open.
            if r.provider != self.provider
                || r.isolation != self.isolation
                || r.software_identity != self.identity
                || r.isolation_qualification != self.qualification
            {
                return Err(Refused {
                    check: Check::Mismatch,
                    why: format!(
                        "the unanswered call's record names {} at {:?} running {:?}, the session opened as {} at {:?} running {:?} (or the tier's qualification differs)",
                        r.provider, r.isolation, r.software_identity, self.provider, self.isolation, self.identity
                    ),
                });
            }
            Ok(r)
        });
        match checked {
            Err(r) => {
                self.stop_after(digest, &r.to_string());
                Error::Record(r)
            }
            Ok(record) => {
                self.chain.advance(&record);
                Error::Unanswered { record: Box::new(record), error: Box::new(e) }
            }
        }
    }

    fn answered(&mut self, sent: &Request, digest: &str, v: &Value) -> Result<Checked, Error> {
        let answer = match SessionRunAnswer::from_json(v) {
            Ok(a) => a,
            Err(m) => {
                self.stop_after(digest, &m.to_string());
                return Err(m.into());
            }
        };
        if answer.ended != "open" {
            self.end = Some(Ended { reason: answer.ended.into(), detail: answer.end_detail.clone() });
        }
        let Some(run) = answer.run else {
            self.stop_after(digest, "the answer carries no run");
            return Err(Error::Malformed("the session call's answer carries no run".into()));
        };
        match check_session_call(sent, &run, &self.chain) {
            Err(r) => {
                self.stop_after(digest, &r.to_string());
                Err(Error::Record(r))
            }
            Ok(record) => {
                self.chain.advance(&record);
                // Kept only when the session asked for it and it names this call's own request
                // and result digests: a hint the call's record does not bear out is dropped.
                self.repeat_hint = answer.repeat_hint.filter(|h| {
                    self.repeat_hint_after > 0
                        && h.request_sha256 == digest
                        && h.result_sha256 == record.result_sha256
                        && h.after == self.repeat_hint_after
                        && h.count >= h.after
                });
                Ok(Checked { response: run, record })
            }
        }
    }

    /// The session's checkpoint, for the application to save where only it can write.
    /// Refused when the client has no daemon name, and when the session is stopped, closed or
    /// ended.
    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        let refuse = |why: &str| usage(format!("this session cannot be checkpointed: {why}"));
        let Some(daemon) = &self.client.daemon_name else {
            return refuse("the client has no daemon name (Client::with_daemon_name)");
        };
        if let Some(why) = &self.stopped {
            return refuse(why);
        }
        if self.closed.is_some() {
            return refuse("the session is closed");
        }
        if let Some(end) = &self.end {
            return refuse(&format!("the session ended ({})", end.reason));
        }
        Ok(Checkpoint {
            version: CHECKPOINT_VERSION,
            daemon: daemon.clone(),
            session: self.chain.fingerprint.clone(),
            generation: self.generation,
            calls: self.chain.sequence,
            last_record_sha256: self.chain.last.clone(),
            provider: self.provider.clone(),
            isolation: self.isolation.clone(),
            isolation_qualification: self.qualification.clone(),
            software_identity: self.identity.clone(),
            open_floor: self.floor.clone(),
            open_rule: software_rule_id(&self.rule),
            expires_unix_ms: self.expires_unix_ms,
            idle_timeout_ms: self.idle_timeout_ms,
            recovering_request_sha256: self.recovering.as_ref().map_or_else(String::new, |l| l.request_sha256.clone()),
        })
    }

    /// Ends the session (or collects one that ended by itself) and checks the daemon's count
    /// of executed calls and its last record against the chain this client saw. A difference
    /// means some call this client did not make ran in the session: refused (`chain`), with
    /// the daemon's statement kept in [`Session::closed_summary`]. A second close returns the
    /// first one's outcome without another request, since the daemon forgets a session at
    /// its first close.
    pub fn close(&mut self) -> Result<Summary, Error> {
        if let Some((sum, problem)) = &self.closed {
            return problem.clone().map_or_else(|| Ok(sum.clone()), |p| Err(Error::Record(p)));
        }
        if self.stale {
            return Err(Error::Stopped("another worker attached the session; this worker must not close it".into()));
        }
        let body = format!(
            "{{\"protocol\":{PROTOCOL},\"sessionId\":{},\"generation\":\"{}\"}}",
            quote(&self.id),
            self.generation
        );
        let v = match self.client.call("CloseSession", &body) {
            Err(Error::Call(e)) => {
                if e.stale_owner() {
                    self.stop_stale();
                }
                return Err(Error::Call(e));
            }
            Err(e) => return Err(e),
            Ok(v) => v,
        };
        let a = CloseAnswer::from_json(&v)?;
        // A close that names no end ended the session all the same, for a reason the daemon
        // did not give: "unknown", never "open".
        let ended = if a.ended == "open" { "unknown" } else { a.ended };
        let sum = Summary {
            session: a.session,
            calls: a.calls,
            last_record_sha256: a.last_record_sha256,
            ended: ended.to_owned(),
        };
        if self.end.is_none() {
            self.end = Some(Ended { reason: sum.ended.clone(), detail: String::new() });
        }
        let problem = (sum.session != self.chain.fingerprint
            || sum.calls != self.chain.sequence
            || sum.last_record_sha256 != self.chain.last)
            .then(|| Refused {
                check: Check::Chain,
                why: format!(
                    "the daemon counts {} calls ending {:?} in session {}, this client saw {} ending {:?} in {}",
                    sum.calls,
                    sum.last_record_sha256,
                    sum.session,
                    self.chain.sequence,
                    self.chain.last,
                    self.chain.fingerprint
                ),
            });
        self.closed = Some((sum.clone(), problem.clone()));
        problem.map_or(Ok(sum), |p| Err(Error::Record(p)))
    }

    /// Closes a session refused at open, ignoring the outcome: the session exists on the
    /// daemon either way, and the daemon ends one it never hears from at its lifetime. The
    /// caller is waiting for the refusal, so the close has a short budget of its own.
    fn close_rejected(&mut self) {
        let body = format!("{{\"protocol\":{PROTOCOL},\"sessionId\":{},\"generation\":\"1\"}}", quote(&self.id));
        let _ = self.client.call_within("CloseSession", &body, REJECTED_CLOSE_BUDGET);
    }
}

#[cfg(test)]
mod tests {
    use super::{Checkpoint, lost_record};
    use crate::record::record_digest;
    use crate::tables::CHECKPOINT_VERSION;
    use crate::wire::Record;

    // A checkpoint at the last place a chain can reach names no next place, so the record
    // of a call after it is refused rather than its place computed past the end.
    #[test]
    fn a_lost_record_after_a_checkpoint_at_the_last_place_is_refused() {
        let cp = Checkpoint {
            version: CHECKPOINT_VERSION,
            daemon: "d".into(),
            session: "a".repeat(64),
            generation: 2,
            calls: u64::MAX,
            last_record_sha256: "b".repeat(64),
            provider: "docker".into(),
            isolation: "container".into(),
            expires_unix_ms: 1,
            ..Checkpoint::default()
        };
        let mut r = Record {
            version: crate::tables::RECORD_VERSION,
            request_sha256: "c".repeat(64),
            unanswered: "deadline_exceeded".into(),
            provider: "docker".into(),
            isolation: "container".into(),
            started_unix_ms: 1,
            ended_unix_ms: 2,
            session: cp.session.clone(),
            sequence: u64::MAX,
            previous_sha256: cp.last_record_sha256.clone(),
            ..Record::default()
        };
        r.sha256 = record_digest(&r);
        let why = lost_record(&cp, &"c".repeat(64), r).expect_err("a place past the last");
        assert!(why.contains("not the checkpoint's next call"), "{why}");
    }
}
