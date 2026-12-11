// Sessions against a scripted daemon on 127.0.0.1 that keeps a real session's state (the
// ownership generation, the count of calls, the last record) and answers honestly, except
// for the one lie each test scripts. Every lie a daemon can tell about a session is here: an
// open that states another generation, fingerprint, floor, rule, tier or software; a call's
// record that breaks the chain, names another session, changes the result, or comes from an
// old version; an ownership refusal; the record of a call that may have run, honest and
// broken; an unmarked error; a close that counts wrong; an attach answer that does not repeat
// its checkpoint, and the record of a lost call that is not the one named.
//
// The scripted daemon stamps its records with this crate's own digest code, so these test
// the session's calls and state; tests/vectors.rs and tests/broken.rs test the digests and
// the record rules against the files every client reads.

// Test code: short names for the scripted daemon, the session and its answers read better here.
#![allow(clippy::similar_names, clippy::many_single_char_names, clippy::too_many_lines)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use plimsoll_client::client::{Client, Error};
use plimsoll_client::json::{self, Value};
use plimsoll_client::record::{
    Check, record_digest, request_digest, result_digest, session_fingerprint, software_rule_id,
};
use plimsoll_client::session::{AttachOptions, Checkpoint, OpenOptions, Session, owner_digest};
use plimsoll_client::tables::{CHECKPOINT_MISMATCH_TEXT, STALE_OWNER_TEXT};
use plimsoll_client::wire::{File, Payload, Record, Request, Response, SoftwareRule, quote};

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";
const IDENTITY: &str = "plimsoll/sandbox:test";
const EXPIRES: i64 = 1_790_000_600_000;

/// The one lie the scripted daemon tells, on the request it is scripted for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Lie {
    Honest,
    OpenGeneration,
    OpenFingerprint,
    OpenFloorEcho,
    OpenRuleEcho,
    OpenTier,
    OpenIdentity,
    /// A call someone else made ran first: the record's sequence skips one.
    Skip,
    Previous,
    OtherSession,
    ResultChanged,
    OldVersion,
    WrongKind,
    TierBelowFloor,
    NoRecord,
    NoEcho,
    Stale,
    Marked,
    /// The call ran but its answer was an error with no mark and no record.
    Unmarked,
    Unanswered,
    UnansweredOtherRequest,
    UnansweredSkip,
    UnansweredOtherEvidence,
    UnansweredMarked,
    Ended,
    CloseCount,
    CloseLast,
    CloseFingerprint,
    AttachGeneration,
    AttachHead,
    AttachFingerprint,
    AttachEvidence,
    AttachFloor,
    AttachExpiry,
    AttachLostUnnamed,
    AttachLostOtherCall,
    AttachLostNotNext,
    AttachProvider,
    AttachQualification,
    AttachIdentity,
    AttachLostOtherEvidence,
    AttachLostOldVersion,
    AttachLostUnsealed,
    /// A refusal marked not dispatched that also says the session ended.
    EndedMarked,
    /// A close whose answer names no end.
    CloseNoEnd,
    /// Another holder's call ran in the session just before this request, so the daemon's
    /// head is no longer the one the request states.
    ForeignCall,
    /// A repeat hint that names another request's digest than the call's own.
    HintOtherRequest,
}

#[derive(Default)]
struct State {
    generation: u64,
    calls: u64,
    last: String,
    last_record: Option<Record>,
    floor: String,
    rule: SoftwareRule,
    /// The repeat hint's threshold for this session, 0 when the open did not ask, and the
    /// streak so far: the request and result digests it shares and its length.
    repeat_after: u32,
    streak: (String, String, u32),
}

/// A scripted daemon: `seen` holds every request it read, by method, with its body.
struct Fake {
    url: String,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    script: Arc<Mutex<Vec<Lie>>>,
}

impl Fake {
    fn client(&self) -> Client {
        Client::new(&self.url).unwrap().with_token("tok").unwrap().with_daemon_name("fake").unwrap()
    }

    /// Scripts the next requests' lies, in order; requests past the script are honest.
    fn then(&self, lies: &[Lie]) {
        self.script.lock().unwrap().extend_from_slice(lies);
    }

    fn methods(&self) -> Vec<String> {
        self.seen.lock().unwrap().iter().map(|(m, _)| m.clone()).collect()
    }

    fn last_body(&self, method: &str) -> Value {
        self.seen.lock().unwrap().iter().rev().find(|(m, _)| m == method).unwrap().1.clone()
    }

    fn count(&self, method: &str) -> usize {
        self.methods().iter().filter(|m| *m == method).count()
    }
}

fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| n | u32::from(x) << (16 - 8 * i));
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

fn varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let b = u8::try_from(n & 0x7f).unwrap();
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// A record as the protobuf bytes of an `UnansweredCall` detail, in base64.
fn unanswered_detail(r: &Record) -> String {
    let mut m = Vec::new();
    let s = |field: u64, v: &str, m: &mut Vec<u8>| {
        if !v.is_empty() {
            varint(field << 3 | 2, m);
            varint(v.len() as u64, m);
            m.extend_from_slice(v.as_bytes());
        }
    };
    varint(1 << 3, &mut m);
    varint(u64::from(r.version), &mut m);
    for (f, v) in [
        (2, &r.request_sha256),
        (3, &r.result_sha256),
        (4, &r.provider),
        (5, &r.isolation),
        (6, &r.environment),
        (7, &r.policy),
        (10, &r.session),
        (12, &r.previous_sha256),
        (13, &r.sha256),
        (14, &r.software_identity),
        (15, &r.software_rule_id),
        (16, &r.unanswered),
        (17, &r.instance),
        (18, &r.isolation_qualification),
        (20, &r.daemon_version),
    ] {
        s(f, v, &mut m);
    }
    for (f, v) in [(8, r.started_unix_ms), (9, r.ended_unix_ms)] {
        varint(f << 3, &mut m);
        varint(u64::from_ne_bytes(v.to_ne_bytes()), &mut m);
    }
    varint(11 << 3, &mut m);
    varint(r.sequence, &mut m);
    let mut outer = vec![0x0a];
    varint(m.len() as u64, &mut outer);
    outer.extend_from_slice(&m);
    b64(&outer)
}

fn error_answer(code: &str, message: &str, details: &[(&str, String)]) -> (u16, String) {
    let ds: Vec<String> =
        details.iter().map(|(t, v)| format!("{{\"type\":{},\"value\":{}}}", quote(t), quote(v))).collect();
    let status = match code {
        "failed_precondition" => 400,
        "resource_exhausted" => 429,
        _ => 500,
    };
    (status, format!("{{\"code\":{},\"message\":{},\"details\":[{}]}}", quote(code), quote(message), ds.join(",")))
}

fn rule_json(r: &SoftwareRule) -> String {
    if r.mode.is_empty() {
        return String::new();
    }
    let ids: Vec<String> = r.identities.iter().map(|s| quote(s)).collect();
    format!(",\"softwareRule\":{{\"mode\":{},\"identities\":[{}]}}", quote(&r.mode), ids.join(","))
}

fn info_json(st: &State, lie: Lie, generation: u64) -> String {
    let fp = if lie == Lie::OpenFingerprint || lie == Lie::AttachFingerprint {
        session_fingerprint(OTHER_ID)
    } else {
        session_fingerprint(ID)
    };
    let isolation = match lie {
        Lie::OpenTier => "process",
        Lie::AttachEvidence => "kernel",
        _ => "container",
    };
    let identity = if lie == Lie::OpenIdentity || lie == Lie::AttachIdentity { "other/image:1" } else { IDENTITY };
    let provider = if lie == Lie::AttachProvider { "e2b" } else { "docker" };
    let qualification =
        if lie == Lie::AttachQualification { ",\"isolationQualification\":\"Stated only now.\"" } else { "" };
    let floor = match lie {
        Lie::OpenFloorEcho | Lie::AttachFloor => "process".to_owned(),
        _ => st.floor.clone(),
    };
    let rule = if lie == Lie::OpenRuleEcho {
        SoftwareRule { mode: "exact".into(), identities: vec!["another/one:2".into()] }
    } else {
        st.rule.clone()
    };
    let expires = if lie == Lie::AttachExpiry { EXPIRES + 1 } else { EXPIRES };
    let floor = if floor.is_empty() { String::new() } else { format!(",\"minimumIsolation\":{}", quote(&floor)) };
    let qualification = if st.repeat_after > 0 {
        format!("{qualification},\"repeatHintAfter\":{}", st.repeat_after)
    } else {
        qualification.to_owned()
    };
    format!(
        "{{\"sessionId\":\"{ID}\",\"session\":\"{fp}\",\"sandbox\":\"{provider}\",\"isolation\":\"{isolation}\",\
         \"expiresUnixMs\":\"{expires}\",\"idleTimeoutMs\":300000,\"softwareIdentity\":\"{identity}\",\
         \"generation\":\"{generation}\"{floor}{qualification}{}}}",
        rule_json(&rule)
    )
}

/// The run a call answers with, as JSON without its record, by the request's kind.
fn result_json(req: &Request, lie: Lie) -> String {
    let kind = match (&req.payload, lie) {
        (Payload::JavaScript { .. }, Lie::WrongKind) | (Payload::Cell { .. }, _) => "cell",
        (Payload::JavaScript { .. }, _) => "javascript",
        _ => "project",
    };
    let stdout = if lie == Lie::ResultChanged { "bm8K" } else { "b2sK" };
    let body = match kind {
        "javascript" => format!("\"javascript\":{{\"stdout\":\"{stdout}\"}}"),
        "cell" => format!("\"cell\":{{\"stdout\":\"{stdout}\",\"interpreterStarted\":true}}"),
        _ => format!(
            "\"project\":{{\"outcome\":\"PROJECT_OUTCOME_COMPLETED\",\"steps\":[{{\"command\":\"make\",\"stdout\":\"{stdout}\"}}]}}"
        ),
    };
    let isolation = if lie == Lie::TierBelowFloor { "process" } else { "container" };
    format!(
        "\"sandbox\":\"docker\",\"isolation\":\"{isolation}\",\"environment\":\"img\",\"softwareIdentity\":\"{IDENTITY}\",\
         \"daemonVersion\":\"v0.28.0\",{body}"
    )
}

/// The record an honest daemon stamps for a call, before any lie.
fn stamp(req: &Request, run_json: &str, st: &State) -> Record {
    let resp = Response::from_json(&json::parse(&format!("{{{run_json}}}")).unwrap()).unwrap();
    let mut r = Record {
        version: plimsoll_client::tables::RECORD_VERSION,
        request_sha256: request_digest(req),
        result_sha256: result_digest(&resp, plimsoll_client::tables::RECORD_VERSION),
        provider: resp.sandbox.clone(),
        isolation: resp.isolation.clone(),
        environment: resp.environment.clone(),
        software_identity: resp.software_identity.clone(),
        software_rule_id: software_rule_id(&req.software_rule),
        daemon_version: resp.daemon_version.clone(),
        started_unix_ms: 1_790_000_000_000,
        ended_unix_ms: 1_790_000_000_010,
        session: session_fingerprint(ID),
        sequence: st.calls + 1,
        previous_sha256: st.last.clone(),
        ..Record::default()
    };
    r.sha256 = record_digest(&r);
    r
}

fn seal(mut r: Record) -> Record {
    r.sha256 = record_digest(&r);
    r
}

fn stale() -> (u16, String) {
    error_answer("failed_precondition", STALE_OWNER_TEXT, &[("plimsoll.v1.NotDispatched", b64(&[0x08, 2]))])
}

/// The daemon's refusal of a call whose head is not the session's: the constant text, reason
/// request, and the daemon's own head as a `SessionHeadMismatch` detail.
fn head_mismatch(st: &State) -> (u16, String) {
    let mut head = vec![0x08, u8::try_from(st.generation).unwrap(), 0x10, u8::try_from(st.calls).unwrap()];
    if !st.last.is_empty() {
        head.push(0x1a);
        head.push(u8::try_from(st.last.len()).unwrap());
        head.extend_from_slice(st.last.as_bytes());
    }
    let mut detail = vec![0x0a, u8::try_from(head.len()).unwrap()];
    detail.extend(head);
    error_answer(
        "failed_precondition",
        plimsoll_client::tables::CHECKPOINT_MISMATCH_TEXT,
        &[("plimsoll.v1.NotDispatched", b64(&[0x08, 1])), ("plimsoll.v1.SessionHeadMismatch", b64(&detail))],
    )
}

/// One answer of the scripted daemon: the HTTP status and the JSON body.
#[allow(clippy::too_many_lines)]
fn answer(method: &str, body: &Value, st: &mut State, lie: Lie) -> (u16, String) {
    match method {
        "OpenSession" => {
            st.generation = 1;
            st.calls = 0;
            st.last.clear();
            body.get("minimumIsolation").and_then(Value::as_str).unwrap_or("").clone_into(&mut st.floor);
            st.rule = match body.get("softwareRule") {
                Some(r) => SoftwareRule {
                    mode: r.get("mode").and_then(Value::as_str).unwrap().to_owned(),
                    identities: r
                        .get("identities")
                        .and_then(Value::as_array)
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_owned())
                        .collect(),
                },
                None => SoftwareRule::default(),
            };
            st.repeat_after = if body.get("repeatHint") == Some(&Value::Bool(true)) { 3 } else { 0 };
            st.streak = Default::default();
            let generation = if lie == Lie::OpenGeneration { 2 } else { 1 };
            (200, info_json(st, lie, generation))
        }
        "SessionRun" => {
            let req = Request::from_json(body, true).unwrap();
            if req.session_id.as_deref() != Some(ID) {
                return error_answer("not_found", "no such session", &[("plimsoll.v1.NotDispatched", b64(&[0x08, 1]))]);
            }
            if lie == Lie::ForeignCall {
                st.calls += 1;
                st.last = "f".repeat(64);
            }
            let head = req.head.clone().expect("a session call states its head");
            if head.generation != st.generation || lie == Lie::Stale {
                return stale();
            }
            if head.calls != st.calls || head.last_record_sha256 != st.last {
                return head_mismatch(st);
            }
            if lie == Lie::EndedMarked {
                return error_answer(
                    "failed_precondition",
                    "the session expired",
                    &[
                        ("plimsoll.v1.SessionEnded", b64(&[0x08, 2])),
                        ("plimsoll.v1.NotDispatched", b64(&[0x08, 1])),
                    ],
                );
            }
            if lie == Lie::Marked || lie == Lie::UnansweredMarked {
                let mut d = vec![("plimsoll.v1.NotDispatched", b64(&[0x08, 6]))];
                if lie == Lie::UnansweredMarked {
                    let r = Record { unanswered: "internal".into(), result_sha256: String::new(), ..stamp(&req, &result_json(&req, Lie::Honest), st) };
                    d.push(("plimsoll.v1.UnansweredCall", unanswered_detail(&seal(r))));
                }
                return error_answer("resource_exhausted", "at capacity", &d);
            }
            if lie == Lie::Skip {
                // Someone else's call ran first.
                let other = Request {
                    payload: Payload::JavaScript { code: "theirs".into(), grant_profile: String::new() },
                    ..req.clone()
                };
                let r = stamp(&other, &result_json(&other, Lie::Honest), st);
                st.calls = r.sequence;
                st.last.clone_from(&r.sha256);
            }
            let run = result_json(&req, lie);
            let mut r = stamp(&req, &result_json(&req, if lie == Lie::ResultChanged { Lie::Honest } else { lie }), st);
            if matches!(
                lie,
                Lie::Unanswered
                    | Lie::UnansweredOtherRequest
                    | Lie::UnansweredSkip
                    | Lie::UnansweredOtherEvidence
                    | Lie::Unmarked
            ) {
                r.result_sha256.clear();
                r.unanswered = "deadline_exceeded".into();
                match lie {
                    Lie::UnansweredOtherRequest => r.request_sha256 = request_digest(&Request::default()),
                    Lie::UnansweredSkip => r.sequence += 1,
                    Lie::UnansweredOtherEvidence => r.provider = "e2b".into(),
                    _ => {}
                }
                let r = seal(r);
                st.calls += 1;
                st.last.clone_from(&r.sha256);
                st.last_record = Some(r.clone());
                if lie == Lie::Unmarked {
                    return error_answer("deadline_exceeded", "the call ran out of time", &[]);
                }
                return error_answer(
                    "deadline_exceeded",
                    "the call ran out of time",
                    &[("plimsoll.v1.UnansweredCall", unanswered_detail(&r))],
                );
            }
            match lie {
                Lie::Previous => r.previous_sha256 = "f".repeat(64),
                Lie::OtherSession => r.session = session_fingerprint(OTHER_ID),
                Lie::OldVersion => r.version = 4,
                _ => {}
            }
            let r = seal(r);
            // The daemon's own chain moves on whatever it tells the client.
            st.calls += 1;
            st.last.clone_from(&r.sha256);
            st.last_record = Some(r.clone());
            let record = if lie == Lie::NoRecord { String::new() } else { format!(",\"record\":{}", r.to_json()) };
            let ended = if lie == Lie::Ended { ",\"ended\":\"SESSION_END_DISK_EXCEEDED\",\"endDetail\":\"too big\"" } else { "" };
            // The daemon's streak of identical answers, and the hint once it reaches the threshold.
            if st.streak.0 == r.request_sha256 && st.streak.1 == r.result_sha256 {
                st.streak.2 += 1;
            } else {
                st.streak = (r.request_sha256.clone(), r.result_sha256.clone(), 1);
            }
            let hint = if st.repeat_after > 0 && st.streak.2 >= st.repeat_after {
                let named = if lie == Lie::HintOtherRequest { "e".repeat(64) } else { r.request_sha256.clone() };
                format!(
                    ",\"repeatHint\":{{\"count\":{},\"after\":{},\"requestSha256\":{},\"resultSha256\":{}}}",
                    st.streak.2,
                    st.repeat_after,
                    quote(&named),
                    quote(&r.result_sha256)
                )
            } else {
                String::new()
            };
            (200, format!("{{\"run\":{{{run}{record}}}{ended}{hint}}}"))
        }
        "CloseSession" => {
            let g: u64 = body.get("generation").and_then(Value::as_str).unwrap().parse().unwrap();
            if g != st.generation {
                return stale();
            }
            let fp = if lie == Lie::CloseFingerprint { session_fingerprint(OTHER_ID) } else { session_fingerprint(ID) };
            let calls = if lie == Lie::CloseCount { st.calls + 1 } else { st.calls };
            let last = if lie == Lie::CloseLast { "e".repeat(64) } else { st.last.clone() };
            let ended = if lie == Lie::CloseNoEnd { "" } else { ",\"ended\":\"SESSION_END_CLOSED\"" };
            (200, format!("{{\"session\":\"{fp}\",\"calls\":\"{calls}\",\"lastRecordSha256\":{}{ended}}}", quote(&last)))
        }
        "AttachSession" => {
            let cp = body.get("checkpoint").unwrap();
            let num = |k: &str| -> u64 { cp.get(k).and_then(Value::as_str).unwrap().parse().unwrap() };
            let (generation, calls) = (num("generation"), num("calls"));
            let last = cp.get("lastRecordSha256").and_then(Value::as_str).unwrap().to_owned();
            let named = body.get("lostRequestSha256").and_then(Value::as_str).unwrap_or("").to_owned();
            if generation != st.generation {
                return stale();
            }
            let at_head = calls == st.calls && last == st.last;
            let lost = st.last_record.clone().filter(|r| {
                !named.is_empty() && r.sequence == calls + 1 && r.previous_sha256 == last && r.request_sha256 == named
            });
            if !at_head && lost.is_none() && !matches!(lie, Lie::AttachLostUnnamed) {
                return error_answer(
                    "failed_precondition",
                    CHECKPOINT_MISMATCH_TEXT,
                    &[("plimsoll.v1.NotDispatched", b64(&[0x08, 1]))],
                );
            }
            st.generation += 1;
            let g = if lie == Lie::AttachGeneration { st.generation + 1 } else { st.generation };
            let mut head_calls = if lie == Lie::AttachHead { st.calls + 1 } else { st.calls };
            let mut head_last = st.last.clone();
            let mut lost_json = String::new();
            let lost = match lie {
                Lie::AttachLostUnnamed => st.last_record.clone(),
                Lie::AttachLostOtherCall => lost.map(|r| seal(Record { request_sha256: "a".repeat(64), ..r })),
                Lie::AttachLostNotNext => lost.map(|r| seal(Record { sequence: r.sequence + 1, ..r })),
                Lie::AttachLostOtherEvidence => lost.map(|r| seal(Record { provider: "e2b".into(), ..r })),
                Lie::AttachLostOldVersion => lost.map(|r| seal(Record { version: 4, daemon_version: String::new(), ..r })),
                Lie::AttachLostUnsealed => lost.map(|r| Record { sha256: "1".repeat(64), ..r }),
                _ => lost,
            };
            if let Some(r) = lost {
                lost_json = format!(",\"lostRecord\":{}", r.to_json());
                // The head follows the record it returns, so only the rule each lie breaks
                // can catch it.
                if matches!(
                    lie,
                    Lie::AttachLostOtherCall
                        | Lie::AttachLostNotNext
                        | Lie::AttachLostOtherEvidence
                        | Lie::AttachLostOldVersion
                        | Lie::AttachLostUnsealed
                ) {
                    head_calls = r.sequence;
                    head_last = r.sha256;
                }
            }
            (
                200,
                format!(
                    "{{\"sessionInfo\":{},\"checkpoint\":{{\"generation\":\"{g}\",\"calls\":\"{head_calls}\",\"lastRecordSha256\":{}}}{lost_json}}}",
                    info_json(st, lie, g),
                    quote(&head_last)
                ),
            )
        }
        "Describe" => (200, "{\"sandbox\":\"docker\",\"isolation\":\"container\",\"protocol\":6,\"supportsSessions\":true,\"sessionPool\":2,\"sessionEnvironment\":{\"languages\":[\"javascript\",\"python\"]}}".into()),
        _ => (404, String::new()),
    }
}

fn serve() -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let script: Arc<Mutex<Vec<Lie>>> = Arc::new(Mutex::new(Vec::new()));
    let (seen2, script2) = (seen.clone(), script.clone());
    thread::spawn(move || {
        let mut st = State::default();
        for conn in listener.incoming() {
            let mut s = conn.unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let method = line.split_whitespace().nth(1).unwrap().rsplit('/').next().unwrap().to_owned();
            let (mut id, mut length) = (String::new(), 0usize);
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.eq_ignore_ascii_case("Plimsoll-Request-Id") {
                        v.trim().clone_into(&mut id);
                    } else if k.eq_ignore_ascii_case("Content-Length") {
                        length = v.trim().parse().unwrap();
                    }
                }
            }
            let mut body = vec![0u8; length];
            r.read_exact(&mut body).unwrap();
            let body = json::parse_bytes(&body).unwrap();
            seen2.lock().unwrap().push((method.clone(), body.clone()));
            let lie = {
                let mut q = script2.lock().unwrap();
                if q.is_empty() { Lie::Honest } else { q.remove(0) }
            };
            let (status, out) = answer(&method, &body, &mut st, lie);
            let echo = if lie == Lie::NoEcho { String::new() } else { format!("Plimsoll-Request-Id: {id}\r\n") };
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n{echo}Content-Length: {}\r\n\r\n{out}",
                out.len()
            );
            s.write_all(reply.as_bytes()).unwrap();
        }
    });
    Fake { url, seen, script }
}

fn ruled() -> OpenOptions {
    OpenOptions {
        minimum_isolation: "container".into(),
        software_rule: SoftwareRule { mode: "exact".into(), identities: vec![IDENTITY.into()] },
        ..OpenOptions::default()
    }
}

fn open(f: &Fake) -> Session {
    f.client().open_session(&ruled()).expect("an honest open")
}

fn snippet(code: &str) -> Request {
    Request { payload: Payload::JavaScript { code: code.into(), grant_profile: String::new() }, ..Request::default() }
}

fn refused_as(err: &Error, check: Check, what: &str) {
    let Error::Record(r) = err else { panic!("{what}: not a record refusal: {err}") };
    assert_eq!(r.check, check, "{what}: {}", r.why);
    assert!(!err.nothing_ran(), "{what}");
}

#[test]
fn an_honest_session_runs_snippets_cells_and_projects_and_closes_on_its_chain() {
    let f = serve();
    let mut s = open(&f);
    assert_eq!(s.generation(), 1);
    assert_eq!(s.fingerprint(), session_fingerprint(ID));
    let a = s.run_javascript("console.log('ok')").unwrap();
    let b = s.run_cell("python", "print('ok')").unwrap();
    let c =
        s.run_project(vec![File { path: "Makefile".into(), content: "all:\n".into() }], vec!["make".into()]).unwrap();
    assert_eq!((a.record().sequence, b.record().sequence, c.record().sequence), (1, 2, 3));
    assert_eq!(b.record().previous_sha256, a.record().sha256);
    assert_eq!(s.chain(), (3, c.record().sha256.as_str()));
    // Every call carries the session's ID, this generation, the protocol and the open's floor.
    let body = f.last_body("SessionRun");
    let head = body.get("head").expect("every call states its head");
    assert_eq!(head.get("generation").and_then(Value::as_str), Some("1"));
    assert_eq!(head.get("calls").and_then(Value::as_str), Some("2"));
    assert_eq!(body.get("sessionId").and_then(Value::as_str), Some(ID));
    assert_eq!(body.get("minimumIsolation").and_then(Value::as_str), Some("container"));
    assert!(
        matches!(body.get("protocol"), Some(Value::Number(n)) if *n == plimsoll_client::tables::PROTOCOL.to_string())
    );
    // The ID is a capability: never printed.
    assert!(!format!("{s:?}").contains(ID));
    assert!(!format!("{:?}", f.client()).contains("tok"));
    let sum = s.close().unwrap();
    assert_eq!((sum.calls, sum.ended.as_str()), (3, "closed"));
    assert_eq!(f.last_body("CloseSession").get("generation").and_then(Value::as_str), Some("1"));
    // A second close answers from the first, without a request.
    let n = f.count("CloseSession");
    assert_eq!(s.close().unwrap(), sum);
    assert_eq!(f.count("CloseSession"), n);
    assert!(matches!(s.run_javascript("1"), Err(Error::Stopped(_))));
}

#[test]
fn the_repeat_hint_comes_on_the_third_identical_answer_and_resets() {
    let f = serve();
    let mut s = f.client().open_session(&OpenOptions { repeat_hint: true, ..ruled() }).unwrap();
    assert_eq!(s.repeat_hint_after(), 3);
    assert_eq!(f.last_body("OpenSession").get("repeatHint"), Some(&Value::Bool(true)));
    for n in 1..=2 {
        s.run_javascript("same").unwrap();
        assert!(s.last_repeat_hint().is_none(), "call {n}");
    }
    let third = s.run_javascript("same").unwrap();
    let h = s.last_repeat_hint().expect("the hint on the third").clone();
    assert_eq!((h.count, h.after), (3, 3));
    assert_eq!(h.request_sha256.len(), 64);
    assert_eq!(h.result_sha256, third.record().result_sha256);
    s.run_javascript("same").unwrap();
    assert_eq!(s.last_repeat_hint().map(|h| h.count), Some(4));
    s.run_javascript("other").unwrap();
    assert!(s.last_repeat_hint().is_none(), "a different request resets the streak");
}

#[test]
fn without_the_ask_there_is_no_hint_and_none_is_sent() {
    let f = serve();
    let mut s = open(&f);
    assert_eq!(s.repeat_hint_after(), 0);
    assert!(f.last_body("OpenSession").get("repeatHint").is_none());
    for _ in 0..4 {
        s.run_javascript("same").unwrap();
    }
    assert!(s.last_repeat_hint().is_none());
}

#[test]
fn a_hint_that_names_another_request_is_dropped_and_the_run_still_counts() {
    let f = serve();
    let mut s = f.client().open_session(&OpenOptions { repeat_hint: true, ..ruled() }).unwrap();
    for _ in 0..2 {
        s.run_javascript("same").unwrap();
    }
    f.then(&[Lie::HintOtherRequest]);
    let c = s.run_javascript("same").expect("the run is whole without its hint");
    assert!(s.last_repeat_hint().is_none());
    assert_eq!(c.record().sequence, 3);
}

#[test]
fn an_open_that_states_other_than_was_asked_is_closed_and_refused() {
    let mut n = 0;
    for (lie, check) in [
        (Lie::OpenGeneration, Check::Chain),
        (Lie::OpenFingerprint, Check::Chain),
        (Lie::OpenFloorEcho, Check::Chain),
        (Lie::OpenRuleEcho, Check::Chain),
        (Lie::OpenTier, Check::Floor),
        (Lie::OpenIdentity, Check::Mismatch),
    ] {
        let f = serve();
        f.then(&[lie]);
        let err = f.client().open_session(&ruled()).expect_err("a lying open");
        refused_as(&err, check, &format!("{lie:?}"));
        // The session exists on the daemon either way: it is closed, at generation 1.
        assert_eq!(f.methods(), ["OpenSession", "CloseSession"], "{lie:?}");
        assert_eq!(f.last_body("CloseSession").get("generation").and_then(Value::as_str), Some("1"));
        n += 1;
    }
    eprintln!("{n} lying opens refused and closed");
}

#[test]
fn a_call_whose_record_breaks_the_session_stops_it() {
    let mut n = 0;
    for (lie, check) in [
        (Lie::Skip, Check::Chain),
        (Lie::Previous, Check::Chain),
        (Lie::OtherSession, Check::Chain),
        (Lie::ResultChanged, Check::Mismatch),
        (Lie::OldVersion, Check::Version),
        (Lie::WrongKind, Check::Mismatch),
        (Lie::TierBelowFloor, Check::Floor),
        (Lie::NoRecord, Check::NoRecord),
    ] {
        let f = serve();
        let mut s = open(&f);
        s.run_javascript("first").unwrap();
        f.then(&[lie]);
        let err = s.run_javascript("second").expect_err("a lying call");
        refused_as(&err, check, &format!("{lie:?}"));
        // The call may have run, so the session stops: nothing more is sent, and the call
        // that may have run is named for another worker's attach.
        assert!(s.stopped().is_some(), "{lie:?}");
        let sent = Request::from_json(&f.last_body("SessionRun"), true).unwrap();
        assert_eq!(s.lost_request_sha256(), request_digest(&sent), "{lie:?}");
        let calls = f.count("SessionRun");
        let again = s.run_javascript("third").expect_err("stopped");
        assert!(matches!(again, Error::Stopped(_)) && again.nothing_ran(), "{lie:?}: {again}");
        assert_eq!(f.count("SessionRun"), calls, "{lie:?}: a call was sent after the stop");
        assert!(s.checkpoint().is_err(), "{lie:?}: a stopped session was checkpointed");
        n += 1;
    }
    eprintln!("{n} lying call records refused");
}

#[test]
fn a_session_answer_not_bound_to_its_call_stops_the_session() {
    let f = serve();
    let mut s = open(&f);
    f.then(&[Lie::NoEcho]);
    let err = s.run_javascript("x").expect_err("unbound");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert!(e.answer_not_bound && !err.nothing_ran());
    assert!(s.stopped().is_some());
}

#[test]
fn another_owner_stops_this_worker_and_every_call_carries_the_generation() {
    let f = serve();
    let mut s = open(&f);
    s.run_javascript("one").unwrap();
    let cp = s.checkpoint().unwrap();
    // Another worker takes the session over: the daemon's generation is now 2.
    let mut t = f.client().attach_session(&cp, &AttachOptions::default()).unwrap();
    assert_eq!(t.generation(), 2);
    assert_eq!(t.chain(), s.chain());
    t.run_javascript("two").unwrap();
    let generation = |f: &Fake| {
        f.last_body("SessionRun")
            .get("head")
            .and_then(|h| h.get("generation"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    assert_eq!(generation(&f).as_deref(), Some("2"));
    // This worker's call carries generation 1, which the daemon refuses: nothing ran.
    let err = s.run_javascript("stale").expect_err("stale owner");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert!(e.stale_owner() && err.nothing_ran(), "{e}");
    assert!(s.stopped().is_some());
    let n = f.methods().len();
    assert!(matches!(s.run_javascript("again"), Err(Error::Stopped(_))));
    assert!(matches!(s.close(), Err(Error::Stopped(_))));
    assert_eq!(f.methods().len(), n, "a stale worker sent something");
    // The new owner's close counts both calls.
    assert_eq!(t.close().unwrap().calls, 2);
}

#[test]
fn a_scripted_ownership_refusal_stops_the_session() {
    let f = serve();
    let mut s = open(&f);
    f.then(&[Lie::Stale]);
    let err = s.run_javascript("x").expect_err("stale");
    assert!(matches!(&err, Error::Call(e) if e.stale_owner()) && err.nothing_ran());
    assert_eq!(s.chain().0, 0);
    assert!(matches!(s.close(), Err(Error::Stopped(_))));
}

#[test]
fn a_call_that_may_have_run_is_kept_in_the_chain_when_its_record_checks() {
    let f = serve();
    let mut s = open(&f);
    s.run_javascript("one").unwrap();
    f.then(&[Lie::Unanswered]);
    let err = s.run_javascript("two").expect_err("unanswered");
    let Error::Unanswered { record, error } = &err else { panic!("{err}") };
    assert_eq!(
        (record.sequence, record.unanswered.as_str(), error.code.as_str()),
        (2, "deadline_exceeded", "deadline_exceeded")
    );
    assert!(!err.nothing_ran());
    assert!(s.stopped().is_none(), "an unanswered call whose record checks does not stop the session");
    assert_eq!(s.chain(), (2, record.sha256.as_str()));
    assert_eq!(s.run_javascript("three").unwrap().record().sequence, 3);
    assert_eq!(s.close().unwrap().calls, 3);
}

#[test]
fn a_broken_record_of_a_call_that_may_have_run_stops_the_session() {
    let mut n = 0;
    for (lie, check) in [
        (Lie::UnansweredOtherRequest, Check::Mismatch),
        (Lie::UnansweredSkip, Check::Chain),
        (Lie::UnansweredOtherEvidence, Check::Mismatch),
    ] {
        let f = serve();
        let mut s = open(&f);
        f.then(&[lie]);
        let err = s.run_javascript("x").expect_err("a broken unanswered record");
        refused_as(&err, check, &format!("{lie:?}"));
        assert!(s.stopped().is_some(), "{lie:?}");
        assert_eq!(s.chain().0, 0, "{lie:?}");
        n += 1;
    }
    // With no record at all, the call may have run and nothing says where the chain is.
    let f = serve();
    let mut s = open(&f);
    f.then(&[Lie::Unmarked]);
    let err = s.run_javascript("x").expect_err("unmarked");
    assert!(matches!(&err, Error::Call(e) if e.not_dispatched.is_none() && e.unanswered.is_none()));
    assert!(!err.nothing_ran() && s.stopped().is_some());
    n += 1;
    eprintln!("{n} calls that may have run without a record that checks stop the session");
}

#[test]
fn a_marked_refusal_leaves_the_chain_where_it_was() {
    let f = serve();
    let mut s = open(&f);
    s.run_javascript("one").unwrap();
    for lie in [Lie::Marked, Lie::UnansweredMarked] {
        f.then(&[lie]);
        let err = s.run_javascript("refused").expect_err("at capacity");
        assert!(
            matches!(&err, Error::Call(e) if e.not_dispatched.as_deref() == Some("capacity") && e.unanswered.is_none())
        );
        assert!(err.nothing_ran() && s.stopped().is_none(), "{lie:?}");
        assert_eq!(s.chain().0, 1, "{lie:?}");
    }
    assert_eq!(s.run_javascript("two").unwrap().record().sequence, 2);
    assert_eq!(s.close().unwrap().calls, 2);
}

#[test]
fn an_end_stated_with_a_call_is_kept_and_refuses_a_checkpoint() {
    let f = serve();
    let mut s = open(&f);
    f.then(&[Lie::Ended]);
    s.run_javascript("big").unwrap();
    let end = s.ended().unwrap();
    assert_eq!((end.reason.as_str(), end.detail.as_str()), ("disk_exceeded", "too big"));
    assert!(matches!(s.checkpoint(), Err(Error::Usage(m)) if m.contains("disk_exceeded")));
}

#[test]
fn a_close_that_counts_other_than_the_chain_is_refused() {
    let mut n = 0;
    for lie in [Lie::CloseCount, Lie::CloseLast, Lie::CloseFingerprint] {
        let f = serve();
        let mut s = open(&f);
        s.run_javascript("one").unwrap();
        f.then(&[lie]);
        let err = s.close().expect_err("a close that does not match");
        refused_as(&err, Check::Chain, &format!("{lie:?}"));
        assert!(s.closed_summary().is_some());
        // The second close repeats the first's outcome, without a request.
        let c = f.count("CloseSession");
        assert!(matches!(s.close(), Err(Error::Record(r)) if r.check == Check::Chain));
        assert_eq!(f.count("CloseSession"), c);
        n += 1;
    }
    eprintln!("{n} lying closes refused");
}

#[test]
fn an_attach_answer_that_does_not_repeat_its_checkpoint_is_refused_and_left_alone() {
    let mut n = 0;
    for lie in [
        Lie::AttachGeneration,
        Lie::AttachHead,
        Lie::AttachFingerprint,
        Lie::AttachEvidence,
        Lie::AttachFloor,
        Lie::AttachExpiry,
        Lie::AttachLostUnnamed,
        Lie::AttachProvider,
        Lie::AttachQualification,
        Lie::AttachIdentity,
    ] {
        let f = serve();
        let mut s = open(&f);
        s.run_javascript("one").unwrap();
        let cp = s.checkpoint().unwrap();
        f.then(&[lie]);
        let err = f.client().attach_session(&cp, &AttachOptions::default()).expect_err("a lying attach");
        refused_as(&err, Check::Chain, &format!("{lie:?}"));
        assert!(err.to_string().contains("left as it is"), "{lie:?}: {err}");
        if matches!(lie, Lie::AttachProvider | Lie::AttachQualification | Lie::AttachIdentity) {
            assert!(err.to_string().contains("another provider, tier, qualification or software"), "{lie:?}: {err}");
        }
        // A bad answer gives this client no right to close a session another may be using.
        assert_eq!(f.methods().last().map(String::as_str), Some("AttachSession"), "{lie:?}");
        n += 1;
    }
    eprintln!("{n} lying attaches refused");
}

#[test]
fn an_attach_from_a_stale_checkpoint_is_refused_by_the_daemon() {
    let f = serve();
    let mut s = open(&f);
    let cp = s.checkpoint().unwrap();
    s.run_javascript("one").unwrap();
    let err = f.client().attach_session(&cp, &AttachOptions::default()).expect_err("not the head");
    assert!(matches!(&err, Error::Call(e) if e.checkpoint_mismatch()) && err.nothing_ran(), "{err}");
}

#[test]
fn a_lost_call_is_carried_across_an_explained_gap_and_never_sent_twice() {
    let f = serve();
    let mut s = open(&f);
    s.run_javascript("one").unwrap();
    let cp = s.checkpoint().unwrap();
    f.then(&[Lie::Unmarked]);
    assert!(s.run_javascript("two").is_err());
    let lost = s.lost_request_sha256().to_owned();
    assert_ne!(lost, "");
    let mut t = f
        .client()
        .attach_session(&cp, &AttachOptions { lost_request_sha256: lost.clone(), ..AttachOptions::default() })
        .expect("an explained gap");
    let lost_call = t.lost_call().expect("the session is recovering").clone();
    let rec = lost_call.record.clone().expect("the lost call's record");
    assert_eq!((rec.sequence, rec.request_sha256.as_str()), (2, lost.as_str()));
    assert_eq!(lost_call.request_sha256, lost);
    assert!(lost_call.answer.is_none(), "an unmarked refusal ran nothing the daemon kept an answer for");
    assert_eq!(t.chain(), (2, rec.sha256.as_str()));
    // The checkpoint carries the recovering state, and every call is refused until it is
    // resolved, whatever the call is.
    assert_eq!(t.checkpoint().unwrap().recovering_request_sha256, lost);
    let n = f.count("SessionRun");
    for code in ["one", "two"] {
        let err = t.run_javascript(code).expect_err("a recovering session sends nothing");
        assert!(matches!(err, Error::Recovering) && err.nothing_ran());
    }
    assert_eq!(f.count("SessionRun"), n);
    // Resolving it ends the state; the next call carries the lost call's place as its head.
    t.resolve_lost_call();
    assert!(t.lost_call().is_none());
    assert_eq!(t.checkpoint().unwrap().recovering_request_sha256, "");
    assert_eq!(t.run_javascript("two").unwrap().record().sequence, 3);
    assert_eq!(t.close().unwrap().calls, 3);
}

// A worker that attaches from a checkpoint saved while recovering is recovering too, knowing
// the lost call by its digest alone.
#[test]
fn a_checkpoint_saved_while_recovering_attaches_a_recovering_session() {
    let f = serve();
    let mut s = f.client().open_session(&OpenOptions::default()).unwrap();
    s.run_javascript("one").unwrap();
    let cp = s.checkpoint().unwrap();
    f.then(&[Lie::Unmarked]);
    assert!(s.run_javascript("two").is_err());
    let lost = s.lost_request_sha256().to_owned();
    let t = f
        .client()
        .attach_session(&cp, &AttachOptions { lost_request_sha256: lost.clone(), ..AttachOptions::default() })
        .unwrap();
    let saved = t.checkpoint().unwrap();
    assert_eq!(saved.recovering_request_sha256, lost);
    let mut u =
        f.client().attach_session(&saved, &AttachOptions::default()).expect("attach from a recovering checkpoint");
    let call = u.lost_call().expect("recovering too").clone();
    assert_eq!((call.request_sha256, call.record.is_none(), call.answer.is_none()), (lost, true, true));
    assert!(matches!(u.run_javascript("x").unwrap_err(), Error::Recovering));
    u.resolve_lost_call();
    assert_eq!(u.run_javascript("two").unwrap().record().sequence, 3);
    let _ = t;
}

// A call whose head is not the daemon's is refused by the daemon before it runs, and the
// session stops: the daemon's chain holds a call this client did not send.
#[test]
fn a_session_call_the_daemon_refuses_for_its_head_stops_the_session() {
    let f = serve();
    let mut s = f.client().open_session(&OpenOptions::default()).unwrap();
    s.run_javascript("one").unwrap();
    // Another holder's call moves the daemon's head without this client's chain.
    f.then(&[Lie::ForeignCall]);
    let err = s.run_javascript("two").expect_err("a head the daemon does not hold");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert_eq!(e.not_dispatched.as_deref(), Some("request"));
    assert_eq!(e.head_mismatch().map(|h| (h.generation, h.calls)), Some((1, 2)));
    assert!(err.nothing_ran());
    let stopped = s.stopped().expect("the session stopped");
    assert!(stopped.contains("head on the daemon is not this client's"), "{stopped}");
    assert!(matches!(s.run_javascript("three"), Err(Error::Stopped(_))));
}

#[test]
fn a_lost_call_record_that_is_not_the_named_call_is_refused() {
    let mut n = 0;
    for (lie, why) in [
        (Lie::AttachLostOtherCall, "another call than the one the attach named"),
        (Lie::AttachLostNotNext, "not the checkpoint's next call"),
        (Lie::AttachLostOtherEvidence, "other evidence than the session stated at open"),
        (Lie::AttachLostOldVersion, "not the live version"),
        (Lie::AttachLostUnsealed, "does not check"),
    ] {
        let f = serve();
        let mut s = open(&f);
        let cp = s.checkpoint().unwrap();
        f.then(&[Lie::Unmarked]);
        assert!(s.run_javascript("lost").is_err());
        let lost = s.lost_request_sha256().to_owned();
        f.then(&[lie]);
        let err = f
            .client()
            .attach_session(&cp, &AttachOptions { lost_request_sha256: lost, ..AttachOptions::default() })
            .expect_err("a lost record that is not the named call");
        refused_as(&err, Check::Chain, &format!("{lie:?}"));
        assert!(err.to_string().contains(why), "{lie:?}: {err}");
        n += 1;
    }
    eprintln!("{n} lying lost-call records refused");
}

#[test]
fn refusals_made_here_send_nothing() {
    let f = serve();
    let c = f.client();
    let mut n = 0;
    let mut no = |what: &str, r: Result<Session, Error>| {
        let err = r.expect_err(what);
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{what}: {err}");
        n += 1;
    };
    no("a bad floor", c.open_session(&OpenOptions { minimum_isolation: "none".into(), ..OpenOptions::default() }));
    no(
        "an unknown language",
        c.open_session(&OpenOptions { languages: vec!["ruby".into()], ..OpenOptions::default() }),
    );
    no("an empty owner", c.open_session(&OpenOptions { owner: Some(String::new()), ..OpenOptions::default() }));
    no("a bad trace ID", c.open_session(&OpenOptions { trace_id: "a b".into(), ..OpenOptions::default() }));
    no(
        "a malformed rule",
        c.open_session(&OpenOptions {
            software_rule: SoftwareRule { mode: "exact".into(), identities: vec![] },
            ..OpenOptions::default()
        }),
    );
    assert!(f.methods().is_empty(), "an open refused here was sent");
    let mut s = open(&f);
    let cp = s.checkpoint().unwrap();
    let other = Client::new(&f.url).unwrap().with_daemon_name("another").unwrap();
    no("a checkpoint of another daemon", other.attach_session(&cp, &AttachOptions::default()));
    no("a client with no daemon name", Client::new(&f.url).unwrap().attach_session(&cp, &AttachOptions::default()));
    no(
        "a malformed lost digest",
        c.attach_session(&cp, &AttachOptions { lost_request_sha256: "x".into(), ..AttachOptions::default() }),
    );
    no(
        "an invalid checkpoint",
        c.attach_session(&Checkpoint { generation: 0, ..cp.clone() }, &AttachOptions::default()),
    );
    let mut calls = 0;
    let mut no_call = |what: &str, r: Result<plimsoll_client::client::Checked, Error>| {
        let err = r.expect_err(what);
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{what}: {err}");
        calls += 1;
    };
    no_call("an unknown cell language", s.run_cell("ruby", "1"));
    no_call(
        "a module run",
        s.call(&Request {
            payload: Payload::Module { model: "m".into(), end_time: 1.0, step: 0.1, rows: vec![] },
            ..Request::default()
        }),
    );
    no_call("no payload", s.call(&Request::default()));
    no_call("a session ID the caller set", s.call(&Request { session_id: Some(ID.into()), ..snippet("1") }));
    no_call("a floor that is not a tier", s.call(&Request { minimum_isolation: "strong".into(), ..snippet("1") }));
    no_call("the floor none", s.call(&Request { minimum_isolation: "none".into(), ..snippet("1") }));
    // Go's request checks (sandbox.Validate*; tests/limits.rs holds them to Go's verdicts).
    no_call("code over the limit", s.run_javascript(&"a".repeat(plimsoll_client::tables::MAX_CODE_BYTES + 1)));
    no_call("a NUL byte in a cell's code", s.run_cell("python", "a\0b"));
    no_call(
        "a project file with an unsafe path",
        s.call(&Request {
            payload: Payload::Project {
                grant_profile: String::new(),
                files: vec![File { path: "../x".into(), content: String::new() }],
                steps: vec!["true".into()],
                artifacts: vec![],
            },
            ..Request::default()
        }),
    );
    no_call(
        "a rule sharing no identity",
        s.call(&Request {
            software_rule: SoftwareRule { mode: "exact".into(), identities: vec!["other:1".into()] },
            ..snippet("1")
        }),
    );
    assert_eq!(f.count("SessionRun") + f.count("AttachSession"), 0, "a refusal made here was sent");
    assert!(matches!(
        Client::new(&f.url).unwrap().open_session(&ruled()).unwrap().checkpoint(),
        Err(Error::Usage(m)) if m.contains("daemon name")
    ));
    assert!(Client::new(&f.url).unwrap().with_daemon_name("http://x").is_err());
    eprintln!("{} refusals made here, nothing sent", n + calls + 2);
}

#[test]
fn a_call_carries_the_stronger_floor_and_the_narrower_rule() {
    let f = serve();
    let both = SoftwareRule { mode: "approved".into(), identities: vec![IDENTITY.into(), "spare/image:1".into()] };
    let mut s = f
        .client()
        .open_session(&OpenOptions {
            minimum_isolation: "process".into(),
            software_rule: both,
            ..OpenOptions::default()
        })
        .unwrap();
    s.call(&Request {
        minimum_isolation: "container".into(),
        software_rule: SoftwareRule { mode: "exact".into(), identities: vec![IDENTITY.into()] },
        ..snippet("1")
    })
    .unwrap();
    let body = f.last_body("SessionRun");
    assert_eq!(body.get("minimumIsolation").and_then(Value::as_str), Some("container"));
    let rule = body.get("softwareRule").unwrap();
    assert_eq!(rule.get("mode").and_then(Value::as_str), Some("exact"));
    // A weaker floor than the session's is raised to it, and a call naming no rule carries
    // the session's.
    s.call(&Request { minimum_isolation: "process".into(), ..snippet("2") }).unwrap();
    let body = f.last_body("SessionRun");
    assert_eq!(body.get("minimumIsolation").and_then(Value::as_str), Some("process"));
    let rule = body.get("softwareRule").expect("the session's rule");
    assert_eq!(rule.get("mode").and_then(Value::as_str), Some("approved"));
}

#[test]
fn the_owner_is_sent_as_its_digest_never_its_name() {
    // The vectors every official client's suite repeats (client/session_test.go).
    assert_eq!(
        owner_digest("golden-token-0123456789abcdefghijklmnop", "alice@example.com"),
        "a7305a43c4fad079f2784707cb25f3deee16b1c4d7da700ee664f5657084f80b"
    );
    assert_eq!(
        owner_digest("", "alice@example.com"),
        "b261355cb5012097b8b4ca487cfe786bf9a7fcbc616c9c2fc38469a1c3e5bc8e"
    );
    assert_eq!(
        owner_digest(&"x".repeat(96), "alice@example.com"),
        "8ba693de695d11b0bc31a1f6d91c883f07cceca84910df18d7fbb918ee799c8f"
    );
    let f = serve();
    f.client()
        .open_session(&OpenOptions {
            owner: Some("alice@example.com".into()),
            languages: vec!["python".into(), "python".into()],
            warm_only: true,
            ..OpenOptions::default()
        })
        .unwrap();
    let body = f.last_body("OpenSession");
    assert_eq!(body.get("owner").and_then(Value::as_str), Some(owner_digest("tok", "alice@example.com").as_str()));
    assert_eq!(body.get("languages").and_then(Value::as_array).map(<[Value]>::len), Some(1));
    assert_eq!(body.get("warmOnly"), Some(&Value::Bool(true)));
}

#[test]
fn a_checkpoint_round_trips_through_its_json_form_and_a_malformed_one_is_refused() {
    let f = serve();
    let mut s = open(&f);
    s.run_javascript("1").unwrap();
    let cp = s.checkpoint().unwrap();
    let text = cp.to_json().unwrap();
    assert_eq!(Checkpoint::parse(&text).unwrap(), cp);
    let mut n = 0;
    for (what, bad) in [
        ("not an object", "[]".to_owned()),
        ("a key missing", text.replace(",\"recovering_request_sha256\":\"\"", "")),
        ("a key added", text.replace("{\"version\"", "{\"extra\":1,\"version\"")),
        ("a key twice", text.replace("{\"version\":2", "{\"version\":2,\"version\":1")),
        ("the generation a number", text.replace("\"generation\":\"1\"", "\"generation\":1")),
        ("a leading zero", text.replace("\"calls\":\"1\"", "\"calls\":\"01\"")),
        ("the version a string", text.replace("\"version\":2", "\"version\":\"2\"")),
        ("the version 1", text.replace("\"version\":2", "\"version\":1")),
        ("the version 1.0", text.replace("\"version\":2", "\"version\":2.0")),
        ("generation 0", text.replace("\"generation\":\"1\"", "\"generation\":\"0\"")),
        ("a URL for a daemon", text.replace("\"daemon\":\"fake\"", "\"daemon\":\"http://x\"")),
        ("a fingerprint in capitals", text.replace(&cp.session, &cp.session.to_uppercase())),
        ("calls with no last record", text.replace(&cp.last_record_sha256, "")),
        (
            "a last record that is no digest",
            text.replace(&cp.last_record_sha256, &cp.last_record_sha256.to_uppercase()),
        ),
        ("no calls with a last record", text.replace("\"calls\":\"1\"", "\"calls\":\"0\"")),
        ("a tier below the floor", text.replace("\"isolation\":\"container\"", "\"isolation\":\"process\"")),
        ("the tier none", text.replace("\"isolation\":\"container\"", "\"isolation\":\"none\"")),
        ("a rule that is no rule's ID", text.replace(&cp.open_rule, "exact:")),
        ("no expiry", text.replace(&format!("\"expires_unix_ms\":{EXPIRES}"), "\"expires_unix_ms\":0")),
        ("an idle timeout past 32 bits", text.replace("\"idle_timeout_ms\":300000", "\"idle_timeout_ms\":4294967296")),
        (
            "a lost call that is no digest",
            text.replace("\"recovering_request_sha256\":\"\"", "\"recovering_request_sha256\":\"abc\""),
        ),
        ("text after the object", format!("{text} {{}}")),
        ("an empty provider", text.replace("\"provider\":\"docker\"", "\"provider\":\"\"")),
    ] {
        assert_ne!(bad, text, "{what}: the case changed nothing");
        assert!(matches!(Checkpoint::parse(&bad), Err(Error::Usage(_))), "{what}: accepted");
        n += 1;
    }
    // A lost call needs a call before it: with no calls there is none to have lost.
    let fresh = Checkpoint { calls: 0, last_record_sha256: String::new(), ..cp.clone() };
    fresh.validate().expect("a checkpoint before the first call");
    let lost = Checkpoint { recovering_request_sha256: "a".repeat(64), ..fresh };
    assert!(lost.validate().is_err(), "a lost call with no calls was accepted");
    n += 1;
    eprintln!("{n} malformed checkpoints refused");
}

#[test]
fn describe_reads_what_the_daemon_offers() {
    let f = serve();
    let d = f.client().describe().unwrap();
    assert!(d.supports_sessions && d.protocol == 6 && d.session_pool == 2);
    assert_eq!(d.session_environment.languages, ["javascript", "python"]);
}

// The record of the call after the checkpoint, returned by an attach that named no lost
// call: refused for that reason (a later check would refuse it too, for another).
#[test]
fn a_lost_call_record_returned_to_an_attach_that_named_none_is_refused() {
    let f = serve();
    let mut s = open(&f);
    let cp = s.checkpoint().unwrap();
    f.then(&[Lie::Unmarked]);
    assert!(s.run_javascript("lost").is_err());
    f.then(&[Lie::AttachLostUnnamed]);
    let err = f.client().attach_session(&cp, &AttachOptions::default()).expect_err("an unasked-for lost record");
    refused_as(&err, Check::Chain, "unnamed");
    assert!(err.to_string().contains("named no lost call"), "{err}");
}

#[test]
fn a_call_asking_a_weaker_floor_than_the_session_is_sent_with_the_sessions() {
    let f = serve();
    let mut s = open(&f);
    s.call(&Request { minimum_isolation: "process".into(), ..snippet("1") }).unwrap();
    let body = f.last_body("SessionRun");
    assert_eq!(body.get("minimumIsolation").and_then(Value::as_str), Some("container"));
}

// A call refused for a recovering session sends nothing, and a call after resolving that may
// have run is kept in the chain as it is for any session.
#[test]
fn a_call_that_may_have_run_after_resolving_a_takeover_is_kept_in_the_chain() {
    let f = serve();
    let mut s = open(&f);
    s.run_javascript("one").unwrap();
    let cp = s.checkpoint().unwrap();
    f.then(&[Lie::Unmarked]);
    assert!(s.run_javascript("two").is_err());
    let lost = s.lost_request_sha256().to_owned();
    let mut t = f
        .client()
        .attach_session(&cp, &AttachOptions { lost_request_sha256: lost, ..AttachOptions::default() })
        .expect("an explained gap");
    t.resolve_lost_call();
    f.then(&[Lie::Unanswered]);
    let err = t.run_javascript("three").expect_err("a call that may have run");
    assert!(matches!(err, Error::Unanswered { .. }), "{err}");
    assert_eq!(t.chain().0, 3);
    t.run_javascript("two").expect("the lost call's code, sent on purpose now");
}

#[test]
fn an_end_stated_beside_a_refusal_is_kept() {
    let f = serve();
    let mut s = open(&f);
    f.then(&[Lie::EndedMarked]);
    let err = s.run_javascript("1").expect_err("refused");
    assert!(err.nothing_ran(), "{err}");
    assert_eq!(s.ended().map(|e| e.reason.as_str()), Some("expired"));
    assert!(s.checkpoint().is_err(), "an ended session was checkpointed");
}

// A close whose answer names no end ended the session all the same: its end reads
// "unknown", never "open" (review finding 7).
#[test]
fn a_close_that_names_no_end_reads_unknown() {
    let f = serve();
    let mut s = open(&f);
    f.then(&[Lie::CloseNoEnd]);
    let sum = s.close().expect("an honest count");
    assert_eq!(sum.ended, "unknown");
    assert_eq!(s.ended().map(|e| e.reason.as_str()), Some("unknown"));
}
