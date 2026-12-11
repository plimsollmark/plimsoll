// The shared test files every plimsoll client reads, read by this one: the golden
// vectors (record/testdata/golden.json), every release's frozen vectors
// (record/testdata/published/), and the daemon's error answers
// (protocol/testdata/answers.json). Each test counts what it checked and fails if the
// file holds fewer cases than it did when this crate was written, so a test that silently
// stops reading a file fails too.

mod common;

use common::{list, load, published, text};
use plimsoll_client::answer::error_from_wire;
use plimsoll_client::json::Value;
use plimsoll_client::record::{
    check_stored, meets, record_digest, request_digest, result_digest, session_fingerprint, valid_qualification,
};
use plimsoll_client::sha256::{digest, hex};
use plimsoll_client::tables::{RECORD_FIELDS, RETIRED_RECORD_VERSION_TEXT};
use plimsoll_client::wire::{Record, Request, Response};

fn record_of(v: &Value) -> Record {
    let mut r = Record::from_json(v.get("record").unwrap()).unwrap_or_else(|e| panic!("{}: {e}", text(v, "name")));
    // The vectors state the digest beside the record, not inside it.
    if r.sha256.is_empty() {
        text(v, "sha256").clone_into(&mut r.sha256);
    }
    r
}

/// The record version a result vector states it is digested for; the files before version 6
/// state none, and are version 5's.
fn record_version(v: &Value) -> u32 {
    match v.get("recordVersion") {
        Some(Value::Number(n)) => n.parse().expect("a record version"),
        _ => 5,
    }
}

/// Checks every digest vector of one file; returns the number checked.
fn digests(name: &str, g: &Value) -> usize {
    let mut n = 0;
    for v in list(g, "requests") {
        let session = text(v, "kind") == "session";
        let req = Request::from_json(v.get("request").unwrap(), session).unwrap();
        assert_eq!(request_digest(&req), text(v, "sha256"), "{name}: {}", text(v, "name"));
        n += 1;
    }
    for v in list(g, "results") {
        let resp = Response::from_json(v.get("response").unwrap()).unwrap();
        assert_eq!(result_digest(&resp, record_version(v)), text(v, "sha256"), "{name}: {}", text(v, "name"));
        n += 1;
    }
    for v in list(g, "records") {
        let r = record_of(v);
        assert_eq!(record_digest(&r), text(v, "sha256"), "{name}: {}", text(v, "name"));
        // Every record a release wrote passes the stored-record check, as Go's
        // record.CheckStored passes it: a check added to a reader never refuses evidence an
        // earlier release signed.
        check_stored(&r).unwrap_or_else(|e| panic!("{name}: {}: {e}", text(v, "name")));
        n += 1;
    }
    for v in list(g, "sessionFingerprints") {
        assert_eq!(session_fingerprint(text(v, "sessionId")), text(v, "sha256"), "{name}: {}", text(v, "name"));
        n += 1;
    }
    n
}

#[test]
fn golden_digests() {
    let g = load("record/testdata/golden.json");
    let n = digests("golden.json", &g);
    // At least the vectors there were when this crate was written (17); the file has grown with
    // each record version, and its other readers' counts are its own.
    assert!(n >= 17, "golden.json digest vectors: {n}");
    eprintln!("golden.json: {n} digest vectors recomputed");
}

#[test]
fn every_release_vectors_still_hold() {
    let mut total = 0;
    for (name, g) in published() {
        let n = digests(&name, &g);
        assert!(n >= 14, "{name}: only {n} vectors");
        total += n;
    }
    assert!(total >= 28);
    eprintln!("record/testdata/published: {total} vectors recomputed");
}

// Every record version this client reads is held by a vector a release made: golden.json
// or a release's frozen file.
#[test]
fn every_record_version_has_a_vector() {
    let mut held = std::collections::BTreeSet::new();
    let mut files = vec![load("record/testdata/golden.json")];
    files.extend(published().into_iter().map(|(_, g)| g));
    for g in &files {
        for v in list(g, "records") {
            held.insert(record_of(v).version);
        }
    }
    let all: std::collections::BTreeSet<u32> = RECORD_FIELDS.iter().map(|(v, _)| *v).collect();
    assert_eq!(held, all);
}

// Each refused record's digest matches its fields, and every reader must refuse it anyway,
// for the reason it gives.
#[test]
fn golden_refused_records_are_refused() {
    let g = load("record/testdata/golden.json");
    let refused = list(&g, "refused");
    assert!(refused.len() >= 22, "only {} refused records", refused.len());
    for v in refused {
        let r = record_of(v);
        assert_eq!(
            record_digest(&r),
            text(v, "sha256"),
            "{}: its digest must match, so only the rule refuses it",
            text(v, "name")
        );
        let why = text(v, "why");
        let err = check_stored(&r).expect_err(&format!("{} ({why}) was accepted", text(v, "name")));
        // Refused for the reason the file gives, not for another rule that happens to fire.
        let expect = [
            ("in the provider", "format character"),
            ("bytes", "qualification"),
            ("control", "qualification"),
            ("bidirectional", "qualification"),
            ("line separator", "qualification"),
            ("module version", "daemon version"),
            ("does not cover warm", "does not cover warm"),
            ("does not cover isolation_qualification", "does not cover isolation_qualification"),
            ("not a tier", "is not a tier"),
            ("ends before it starts", "ends before it starts"),
            ("exactly one", "exactly one"),
            ("neither", "exactly one"),
            ("closed set", "not a Connect code"),
        ];
        let (_, says) =
            expect.iter().find(|(k, _)| why.contains(k)).unwrap_or_else(|| panic!("no expected reason for {why:?}"));
        assert!(err.why.contains(says), "{}: refused as {:?}, the file says {why:?}", text(v, "name"), err.why);
    }
    eprintln!("golden.json: {} refused records refused", refused.len());
}

// Records of versions 1 to 3 are retired (the decision of 2026-12-10): each, as its release
// signed it, is refused as retired, naming the retirement, never as forged or as a version
// this client does not know.
#[test]
fn golden_retired_records_are_refused_as_retired() {
    let g = load("record/testdata/golden.json");
    let retired = list(&g, "retired");
    assert_eq!(retired.len(), 3, "golden.json's retired records");
    for v in retired {
        let r = record_of(v);
        let err = check_stored(&r).expect_err(&format!("{} was accepted", text(v, "name")));
        assert_eq!(err.check.name(), "retired", "{}: refused as {err}", text(v, "name"));
        assert!(err.why.contains(RETIRED_RECORD_VERSION_TEXT), "{}: {err}", text(v, "name"));
    }
}

// A field of the wrong JSON type is refused when read, as Go's protojson refuses it, never
// coerced (a string "true" read as true).
#[test]
fn golden_malformed_records_are_not_read() {
    let g = load("record/testdata/golden.json");
    let malformed = list(&g, "malformed");
    assert!(malformed.len() >= 4);
    for v in malformed {
        assert!(
            Record::from_json(v.get("record").unwrap()).is_err(),
            "{} ({}) was read",
            text(v, "name"),
            text(v, "why")
        );
    }
    eprintln!("golden.json: {} malformed records not read", malformed.len());
}

#[test]
fn golden_qualifications_and_tiers() {
    let g = load("record/testdata/golden.json");
    let quals = list(&g, "qualifications");
    assert!(quals.len() >= 31);
    for v in quals {
        let want = v.get("valid") == Some(&Value::Bool(true));
        assert_eq!(valid_qualification(text(v, "text")), want, "{}", text(v, "name"));
    }
    let rows = list(&g, "meets");
    assert_eq!(rows.len(), 49);
    for v in rows {
        let want = v.get("meets") == Some(&Value::Bool(true));
        assert_eq!(
            meets(text(v, "tier"), text(v, "floor")),
            want,
            "{:?} meets {:?}",
            text(v, "tier"),
            text(v, "floor")
        );
    }
    eprintln!("golden.json: {} qualification and {} tier rows", quals.len(), rows.len());
}

// The daemon's error answers, read as the file says: the code, the not-dispatched reason,
// the session's end, and whether the answer is bound to its request.
#[test]
fn shared_answers_read_as_the_file_says() {
    let f = load("protocol/testdata/answers.json");
    let answers = list(&f, "answers");
    assert!(answers.len() >= 15, "only {} answers", answers.len());
    for a in answers {
        let status = u16::try_from(match a.get("status") {
            Some(Value::Number(s)) => s.parse::<u32>().unwrap(),
            _ => panic!("no status"),
        })
        .unwrap();
        let mark = a.get("mark").and_then(Value::as_str);
        let e = error_from_wire(status, text(a, "body").as_bytes(), text(a, "echo") == "match", mark);
        let want = a.get("expect").unwrap();
        let name = text(a, "name");
        assert_eq!(e.code, text(want, "code"), "{name}: code");
        assert_eq!(e.not_dispatched.as_deref().unwrap_or(""), text(want, "notDispatched"), "{name}: not dispatched");
        assert_eq!(e.session_ended.as_deref().unwrap_or(""), text(want, "sessionEnded"), "{name}: session ended");
        assert_eq!(Some(&Value::Bool(e.answer_not_bound)), want.get("answerNotBound"), "{name}: bound");
    }
    eprintln!("answers.json: {} answers read as the file says", answers.len());
}

// SHA-256 against Python's hashlib on every length from 0 to 1,100 bytes.
#[test]
fn sha256_matches_hashlib_at_every_length() {
    let f = load("clients/rust/testdata/sha256-lengths.json");
    let want = list(&f, "digests");
    assert_eq!(want.len(), 1101);
    let data: Vec<u8> = (0..1100u32).map(|i| u8::try_from((31 * i + 7) % 256).unwrap()).collect();
    for (n, w) in want.iter().enumerate() {
        assert_eq!(hex(&digest(&data[..n])), w.as_str().unwrap(), "length {n}");
    }
}

// A stale owner's refusal is code failed_precondition, reason permission and no session
// end; the same reason under another code, or beside an end, is not one.
#[test]
fn a_stale_owner_is_told_by_its_code_reason_and_no_end() {
    use plimsoll_client::answer::CallError;
    let stale = CallError {
        code: "failed_precondition".into(),
        message: "m".into(),
        not_dispatched: Some("permission".into()),
        session_ended: None,
        answer_not_bound: false,
        unanswered: None,
        extra: None,
    };
    assert!(stale.stale_owner());
    assert!(!CallError { code: "permission_denied".into(), ..stale.clone() }.stale_owner(), "another code");
    assert!(!CallError { session_ended: Some("expired".into()), ..stale.clone() }.stale_owner(), "an end");
    assert!(!CallError { not_dispatched: Some("request".into()), ..stale }.stale_owner(), "another reason");
}
