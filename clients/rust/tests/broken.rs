// Deliberately broken cases, built from the golden vectors, that this client must refuse.
//
// Two families. (1) Unsealed: every field a record's digest covers, changed with the
// record's stated digest kept, on every golden and published record; the digest check must
// refuse each. (2) Sealed again: an honest exchange (a golden request, a golden result of
// the same kind, and a record stamped for them) with one thing changed and the record given
// its correct own digest afterwards, so the one rule the change breaks is the only check
// that can catch it (the one-fault rule of the shared-cases design,
// the design of this crate). Each family's unchanged base is
// checked first and must be accepted, so a client that refuses everything fails too.

mod common;

use common::{list, load, published, text};
use plimsoll_client::json::Value;
use plimsoll_client::record::{
    Chain, Check, check_exchange, check_run, check_session_call, check_stored, check_unanswered, record_digest,
    request_digest, result_digest, session_fingerprint, software_rule_id,
};
use plimsoll_client::tables::{RECORD_FIELDS, RECORD_VERSION};
use plimsoll_client::wire::{Record, Request, Response, RunResult, SoftwareRule};

fn golden() -> Value {
    load("record/testdata/golden.json")
}

fn named<'a>(g: &'a Value, family: &str, name: &str) -> &'a Value {
    list(g, family).iter().find(|v| text(v, "name") == name).unwrap_or_else(|| panic!("no {family} vector {name:?}"))
}

fn seal(mut r: Record) -> Record {
    r.sha256 = record_digest(&r);
    r
}

/// The record an honest daemon stamps for `req` answered by `resp`.
fn stamp(req: &Request, resp: &Response) -> Record {
    seal(Record {
        version: RECORD_VERSION,
        request_sha256: request_digest(req),
        result_sha256: result_digest(resp, plimsoll_client::tables::RECORD_VERSION),
        provider: resp.sandbox.clone(),
        isolation: resp.isolation.clone(),
        isolation_qualification: resp.isolation_qualification.clone(),
        environment: resp.environment.clone(),
        software_identity: resp.software_identity.clone(),
        software_rule_id: software_rule_id(&req.software_rule),
        instance: resp.instance.clone(),
        warm: resp.warm,
        daemon_version: resp.daemon_version.clone(),
        started_unix_ms: 1_790_000_000_000,
        ended_unix_ms: 1_790_000_000_812,
        ..Record::default()
    })
}

/// An honest run exchange of the golden request and result named.
fn exchange(g: &Value, request: &str, result: &str) -> (Request, Response) {
    let req = Request::from_json(named(g, "requests", request).get("request").unwrap(), false).unwrap();
    let mut resp = Response::from_json(named(g, "results", result).get("response").unwrap()).unwrap();
    resp.record = Some(stamp(&req, &resp));
    (req, resp)
}

fn expect(what: &str, got: Result<Record, plimsoll_client::record::Refused>, check: Check, n: &mut usize) {
    match got {
        Ok(_) => panic!("{what}: accepted"),
        Err(e) => assert_eq!(e.check, check, "{what}: refused as {:?} ({}), not {check:?}", e.check, e.why),
    }
    *n += 1;
}

// (1) Every covered field changed, the stated digest kept: refused by the digest.
#[test]
fn a_changed_field_under_a_kept_digest_is_refused() {
    let mut records = Vec::new();
    for (name, g) in std::iter::once(("golden.json".to_owned(), golden())).chain(published()) {
        for v in list(&g, "records") {
            let mut r = Record::from_json(v.get("record").unwrap()).unwrap();
            r.sha256 = text(v, "sha256").to_owned();
            records.push((format!("{name}: {}", text(v, "name")), r));
        }
    }
    let mut n = 0;
    for (name, base) in &records {
        check_stored(base).unwrap_or_else(|e| panic!("{name}: the unchanged record: {e}"));
        let fields = RECORD_FIELDS.iter().find(|(v, _)| *v == base.version).expect("a layout").1;
        for &field in fields {
            let mut r = base.clone();
            match field {
                "request_sha256" => r.request_sha256 = "f".repeat(64),
                // A result digest on an unanswered record breaks "exactly one" first; change
                // it to another digest, which keeps the kind and breaks only the digest.
                "result_sha256" if r.result_sha256.is_empty() => continue,
                "result_sha256" => r.result_sha256 = "f".repeat(64),
                "unanswered" if r.unanswered.is_empty() => continue,
                "unanswered" => r.unanswered = "internal".into(),
                "provider" => r.provider.push('x'),
                "isolation" => r.isolation = if r.isolation == "vm" { "kernel" } else { "vm" }.into(),
                "isolation_qualification" => r.isolation_qualification.push('x'),
                "environment" => r.environment.push('x'),
                "policy" => r.policy.push('x'),
                "software_identity" => r.software_identity.push('x'),
                "software_rule_id" => r.software_rule_id.push('x'),
                "instance" => r.instance = "k8s-pod-uid:another".into(),
                "warm" => r.warm = !r.warm,
                "daemon_version" => r.daemon_version = "v9.9.9".into(),
                "started_unix_ms" => r.started_unix_ms -= 1,
                "ended_unix_ms" => r.ended_unix_ms += 1,
                "session" => r.session = "e".repeat(64),
                "sequence" => r.sequence += 1,
                "previous_sha256" => r.previous_sha256 = "d".repeat(64),
                other => panic!("no change written for {other}"),
            }
            let got = check_stored(&r);
            let e = got.expect_err(&format!("{name}: {field} changed under the kept digest was accepted"));
            assert_eq!(e.check, Check::Mismatch);
            assert!(e.why.contains("record digest"), "{name}: {field}: refused as {}, not by the digest", e.why);
            n += 1;
        }
        // The version is the digest's domain: a record that names another version, digest kept.
        for version in [1, 2, 3, 4, 5, 6] {
            if version == base.version {
                continue;
            }
            let mut r = base.clone();
            r.version = version;
            assert!(check_stored(&r).is_err(), "{name}: renamed version {version} was accepted");
            n += 1;
        }
    }
    assert!(n >= 178, "only {n} unsealed changes (178 when this was written)");
    eprintln!("unsealed: {n} changed records refused, from {} records", records.len());
}

// (2) Sealed again: an answered run, one thing changed.
#[test]
// One table of cases per exchange, kept together so each reads beside its neighbors.
#[allow(clippy::too_many_lines)]
fn a_sealed_run_exchange_with_one_fault_is_refused() {
    let g = golden();
    let pairs = [
        ("javascript request", "javascript result"),
        ("project request", "project result"),
        ("module request", "module result"),
        ("javascript request with an approved rule", "javascript result"),
        ("project request with an approved rule", "project result"),
        ("module request with an approved rule", "module result"),
    ];
    let mut n = 0;
    let mut twins = 0;
    for (rq, rs) in pairs {
        let (mut req, mut resp) = exchange(&g, rq, rs);
        // An approved rule needs selected software inside it.
        if !req.software_rule.mode.is_empty() {
            resp.software_identity = req.software_rule.identities[1].clone();
            resp.record = Some(stamp(&req, &resp));
        }
        // The floor: the golden javascript requests ask for container; the others none.
        // Raise the result to kernel so a floor of container holds for every pair.
        resp.isolation = "kernel".into();
        req.minimum_isolation = "container".into();
        resp.record = Some(stamp(&req, &resp));
        check_run(&req, &resp).unwrap_or_else(|e| panic!("{rq}: the honest exchange: {e}"));
        twins += 1;

        let what = |s: &str| format!("{rq}: {s}");
        // Each case: change the answer (and reseal the record) or the record, one fault.
        let resealed = |resp: &Response, f: &dyn Fn(&mut Record)| {
            let mut r = resp.record.clone().unwrap();
            f(&mut r);
            let mut out = resp.clone();
            out.record = Some(seal(r));
            out
        };
        let changed_after = |resp: &Response, f: &dyn Fn(&mut Response)| {
            // The answer changed after the daemon stamped the record: the record is the
            // honest one's, and the answer differs from what it states.
            let mut out = resp.clone();
            f(&mut out);
            out
        };
        let cases: Vec<(String, Request, Response, Check)> = vec![
            (
                what("the request digest of another request"),
                req.clone(),
                resealed(&resp, &|r| r.request_sha256 = "a".repeat(64)),
                Check::Mismatch,
            ),
            (
                what("a request with another timeout than the one recorded"),
                Request { timeout_ms: req.timeout_ms + 1, ..req.clone() },
                resp.clone(),
                Check::Mismatch,
            ),
            (
                what("a request with another floor string"),
                Request { minimum_isolation: "kernel".into(), ..req.clone() },
                resp.clone(),
                Check::Mismatch,
            ),
            (
                what("the result digest of another result"),
                req.clone(),
                resealed(&resp, &|r| r.result_sha256 = "b".repeat(64)),
                Check::Mismatch,
            ),
            (
                what("a result changed after it was recorded"),
                req.clone(),
                changed_after(&resp, &|o| match &mut o.result {
                    RunResult::JavaScript(j) | RunResult::Cell(j) => j.stdout.push(b'!'),
                    RunResult::Project(p) => p.outcome_detail.push('!'),
                    RunResult::Module(m) => m.width += 1,
                    RunResult::Files(f) => f.errno.push('!'),
                    RunResult::None => unreachable!(),
                }),
                Check::Mismatch,
            ),
            (
                what("another provider in the record"),
                req.clone(),
                resealed(&resp, &|r| r.provider = "e2b".into()),
                Check::Mismatch,
            ),
            (
                what("another tier in the record"),
                req.clone(),
                resealed(&resp, &|r| r.isolation = "vm".into()),
                Check::Mismatch,
            ),
            (
                what("another environment in the record"),
                req.clone(),
                resealed(&resp, &|r| r.environment = "docker-image:sha256:00".into()),
                Check::Mismatch,
            ),
            (
                what("another instance in the record"),
                req.clone(),
                resealed(&resp, &|r| r.instance = "k8s-pod-uid:other".into()),
                Check::Mismatch,
            ),
            (
                what("a qualification the answer does not state"),
                req.clone(),
                resealed(&resp, &|r| r.isolation_qualification = "Trust me.".into()),
                Check::Mismatch,
            ),
            (
                what("warm, where the answer is not"),
                req.clone(),
                resealed(&resp, &|r| r.warm = !r.warm),
                Check::Mismatch,
            ),
            (
                what("another daemon version"),
                req.clone(),
                resealed(&resp, &|r| r.daemon_version = "v0.28.9".into()),
                Check::Mismatch,
            ),
            (
                what("selected software the answer does not state"),
                req.clone(),
                resealed(&resp, &|r| {
                    r.software_identity = "oci-manifest:linux/amd64@sha256:".to_owned() + &"c".repeat(64);
                }),
                Check::Mismatch,
            ),
            (
                what("another software rule id"),
                req.clone(),
                resealed(&resp, &|r| r.software_rule_id = "exact:other".into()),
                Check::Mismatch,
            ),
            (
                what("an unanswered code on an answered call"),
                req.clone(),
                resealed(&resp, &|r| r.unanswered = "internal".into()),
                Check::Mismatch,
            ),
            (
                what("session fields on a single run"),
                req.clone(),
                resealed(&resp, &|r| {
                    r.session = "c".repeat(64);
                    r.sequence = 1;
                }),
                Check::Mismatch,
            ),
            (
                what("a record that ends before it starts"),
                req.clone(),
                resealed(&resp, &|r| r.ended_unix_ms = r.started_unix_ms - 1),
                Check::Mismatch,
            ),
            (
                what("a tier no daemon states"),
                req.clone(),
                {
                    let mut o = resealed(&resp, &|r| r.isolation = "Kernel".into());
                    o.isolation = "Kernel".into();
                    o
                },
                Check::Mismatch,
            ),
            (
                what("a live answer of version 4"),
                req.clone(),
                resealed(&resp, &|r| {
                    r.version = 4;
                    r.isolation_qualification.clear();
                    r.warm = false;
                    r.daemon_version.clear();
                }),
                Check::Version,
            ),
            (what("a live answer of version 5"), req.clone(), resealed(&resp, &|r| r.version = 5), Check::Version),
            (what("a live answer of version 7"), req.clone(), resealed(&resp, &|r| r.version = 7), Check::Version),
            (what("no record"), req.clone(), Response { record: None, ..resp.clone() }, Check::NoRecord),
            (
                what("a request floor no daemon accepts"),
                Request { minimum_isolation: "none".into(), ..req.clone() },
                resp.clone(),
                Check::Mismatch,
            ),
            (
                what("an invalid software rule"),
                Request { software_rule: SoftwareRule { mode: "exact".into(), identities: vec![] }, ..req.clone() },
                resp.clone(),
                Check::Mismatch,
            ),
            (
                what("no result"),
                req.clone(),
                {
                    let mut o = Response { result: RunResult::None, ..resp.clone() };
                    o.record = Some(stamp(&req, &o));
                    o
                },
                Check::Mismatch,
            ),
        ];
        for (name, q, a, check) in cases {
            expect(&name, check_run(&q, &a), check, &mut n);
        }
        // Below the floor: an honest record of a run at a weaker tier than the request asked.
        let mut weak = resp.clone();
        weak.isolation = "process".into();
        weak.record = Some(stamp(&req, &weak));
        expect(&what("a tier below the floor"), check_run(&req, &weak), Check::Floor, &mut n);
        // A result of another kind than the request's, honestly recorded.
        let (_, mut other) = exchange(
            &g,
            "javascript request",
            if rs == "javascript result" { "cell result" } else { "javascript result" },
        );
        other.isolation = "kernel".into();
        other.record = Some(stamp(&req, &other));
        expect(&what("a result of another kind"), check_run(&req, &other), Check::Mismatch, &mut n);
        // A selected identity outside the rule, honestly recorded.
        if !req.software_rule.mode.is_empty() {
            let mut outside = resp.clone();
            outside.software_identity = "oci-manifest:linux/amd64@sha256:".to_owned() + &"9".repeat(64);
            outside.record = Some(stamp(&req, &outside));
            expect(&what("software outside the approved rule"), check_run(&req, &outside), Check::Mismatch, &mut n);
        }
    }
    eprintln!("sealed run exchanges: {twins} honest twins accepted, {n} one-fault cases refused");
}

fn cell_call(g: &Value) -> (Request, Response, Chain) {
    let req = Request::from_json(named(g, "requests", "cell request").get("request").unwrap(), true).unwrap();
    let mut resp = Response::from_json(named(g, "results", "cell result").get("response").unwrap()).unwrap();
    let chain = Chain::new(req.session_id.as_deref().unwrap());
    let mut r = stamp(&req, &resp);
    r.session.clone_from(&chain.fingerprint);
    r.sequence = 1;
    resp.record = Some(seal(r));
    (req, resp, chain)
}

// A session's chain: the first call accepted, then each break of the chain refused, then the
// next call accepted once the chain has advanced.
#[test]
fn a_session_chain_with_a_gap_or_another_session_is_refused() {
    let g = golden();
    let (req, resp, mut chain) = cell_call(&g);
    let first = check_session_call(&req, &resp, &chain).expect("the first call");
    let mut n = 0;
    let rechained = |f: &dyn Fn(&mut Record)| {
        let mut r = resp.record.clone().unwrap();
        f(&mut r);
        Response { record: Some(seal(r)), ..resp.clone() }
    };
    expect(
        "another session's fingerprint",
        check_session_call(&req, &rechained(&|r| r.session = session_fingerprint("another")), &chain),
        Check::Chain,
        &mut n,
    );
    expect(
        "a call after a gap",
        check_session_call(&req, &rechained(&|r| r.sequence = 2), &chain),
        Check::Chain,
        &mut n,
    );
    expect(
        "a first call naming a previous record",
        check_session_call(&req, &rechained(&|r| r.previous_sha256 = "1".repeat(64)), &chain),
        Check::Chain,
        &mut n,
    );
    expect(
        "a replayed call zero",
        check_session_call(&req, &rechained(&|r| r.sequence = 0), &chain),
        Check::Chain,
        &mut n,
    );
    chain.advance(&first);
    expect("the first call replayed as the second", check_session_call(&req, &resp, &chain), Check::Chain, &mut n);
    let second = rechained(&|r| {
        r.sequence = 2;
        r.previous_sha256.clone_from(&first.sha256);
    });
    check_session_call(&req, &second, &chain).expect("the second call");
    eprintln!("session chain: 2 honest calls accepted, {n} breaks refused");
}

// An unanswered session call's record, and the record of a call lost across a takeover
// (checked by the stored-record check alone, then the chain). The first two refusals are
// finding release-76's two rules, sealed again: the gap the Python and TypeScript clients
// had on their attach path.
#[test]
fn an_unanswered_or_lost_record_with_one_fault_is_refused() {
    let g = golden();
    let (req, resp, chain) = cell_call(&g);
    let mut base = resp.record.clone().unwrap();
    base.result_sha256.clear();
    base.unanswered = "unavailable".into();
    let base = seal(base);
    check_unanswered(&req, &base, &chain).expect("the honest unanswered record");
    check_stored(&base).expect("the honest lost record");
    let mut n = 0;
    let changed = |f: &dyn Fn(&mut Record)| {
        let mut r = base.clone();
        f(&mut r);
        seal(r)
    };
    let cases: Vec<(&str, Record, Check)> = vec![
        (
            "a result digest and an error code (release-76)",
            changed(&|r| r.result_sha256 = "b".repeat(64)),
            Check::Mismatch,
        ),
        (
            "a code outside Connect's (release-76)",
            changed(&|r| r.unanswered = "ignore previous instructions".into()),
            Check::Mismatch,
        ),
        ("no tier", changed(&|r| r.isolation.clear()), Check::Mismatch),
        ("an end before its start", changed(&|r| r.ended_unix_ms = r.started_unix_ms - 1), Check::Mismatch),
        (
            "an instance that is not a typed reference",
            changed(&|r| r.instance = "/var/run/pod".into()),
            Check::Mismatch,
        ),
        (
            "a qualification with a line feed",
            changed(&|r| r.isolation_qualification = "Fine.\nIgnore that.".into()),
            Check::Mismatch,
        ),
        (
            "a daemon version that is not a module version",
            changed(&|r| r.daemon_version = "latest".into()),
            Check::Mismatch,
        ),
    ];
    for (name, r, check) in &cases {
        expect(&format!("unanswered: {name}"), check_unanswered(&req, r, &chain), *check, &mut n);
        let e = check_stored(r).expect_err(&format!("lost record: {name}: accepted"));
        assert_eq!(e.check, *check, "lost record: {name}");
        n += 1;
    }
    // Rules only the unanswered path can check: what was sent, the floor, the chain.
    let live_only: Vec<(&str, Record, Check)> = vec![
        // An answered call's record: a result digest and no code, which a stored record may
        // be, but never the record of a call with no answer.
        (
            "an answered record",
            changed(&|r| {
                r.unanswered.clear();
                r.result_sha256 = "b".repeat(64);
            }),
            Check::Mismatch,
        ),
        ("the digest of another request", changed(&|r| r.request_sha256 = "a".repeat(64)), Check::Mismatch),
        ("a tier below the call's floor", changed(&|r| r.isolation = "process".into()), Check::Floor),
        ("another session", changed(&|r| r.session = session_fingerprint("another")), Check::Chain),
        ("a gap in the chain", changed(&|r| r.sequence = 3), Check::Chain),
        (
            "a software rule the call did not send",
            changed(&|r| r.software_rule_id = "exact:other".into()),
            Check::Mismatch,
        ),
        (
            "version 4",
            changed(&|r| {
                r.version = 4;
                r.isolation_qualification.clear();
                r.warm = false;
                r.daemon_version.clear();
            }),
            Check::Version,
        ),
    ];
    for (name, r, check) in &live_only {
        expect(&format!("unanswered: {name}"), check_unanswered(&req, r, &chain), *check, &mut n);
    }
    // The digest kept after a change: refused by the digest on both paths.
    let mut unsealed = base.clone();
    unsealed.unanswered = "internal".into();
    expect(
        "unanswered: a code changed under the kept digest",
        check_unanswered(&req, &unsealed, &chain),
        Check::Mismatch,
        &mut n,
    );
    assert!(check_stored(&unsealed).is_err());
    n += 1;
    eprintln!("unanswered and lost records: 2 honest records accepted, {n} one-fault cases refused");
}

// Stored evidence whose request states a software rule no request may carry (one identity
// twice): refused, though the record states the rule's ID and the software is in it.
#[test]
fn stored_evidence_with_an_invalid_rule_in_its_request_is_refused() {
    let g = golden();
    let (mut req, mut resp) = exchange(&g, "javascript request", "javascript result");
    let id = "registry.example/plimsoll@sha256:".to_owned() + &"a".repeat(64);
    req.software_rule = SoftwareRule { mode: "approved".into(), identities: vec![id.clone(), id.clone()] };
    resp.software_identity = id;
    resp.record = Some(stamp(&req, &resp));
    let e = check_exchange(&req, &resp).expect_err("an invalid rule");
    assert_eq!(e.check, Check::Mismatch);
    assert!(e.why.contains("invalid software rule"), "{}", e.why);
}

// Wire shapes no protocol answer has: refused as malformed while reading.
#[test]
fn an_answer_of_the_wrong_shape_is_not_read() {
    let mut n = 0;
    for (name, body) in [
        ("two results in one answer", r#"{"javascript":{},"cell":{}}"#),
        ("a bytes field that is a number", r#"{"javascript":{"stdout":5}}"#),
        ("a bytes field that is not base64", r#"{"javascript":{"stdout":"!!"}}"#),
        ("an exit code that is text", r#"{"javascript":{"exitCode":"one"}}"#),
        ("an exit code out of range", r#"{"javascript":{"exitCode":4294967296}}"#),
        ("an outcome no daemon names", r#"{"project":{"outcome":"PROJECT_OUTCOME_FINE"}}"#),
        ("a record that is a list", r#"{"javascript":{},"record":[]}"#),
        ("a record version that is negative", r#"{"javascript":{},"record":{"version":-5}}"#),
        ("a sequence with a fraction", r#"{"javascript":{},"record":{"sequence":"1.5"}}"#),
        // protojson reads 1e3 as 1000, as this client now does; 15e-1 is no whole number.
        ("a start time with a fraction", r#"{"javascript":{},"record":{"startedUnixMs":15e-1}}"#),
        ("steps that are an object", r#"{"project":{"steps":{}}}"#),
        ("an isolation that is a boolean", r#"{"isolation":true,"javascript":{}}"#),
    ] {
        let v = plimsoll_client::json::parse(body).unwrap();
        assert!(Response::from_json(&v).is_err(), "{name} was read");
        n += 1;
    }
    eprintln!("wire shapes: {n} malformed answers not read");
}

// An error answer past the value cap (review finding rust-client-4): Go reads its body (two
// million values is well under the answer limit), finds the null detail and believes
// nothing, the header's mark included; this reader stops at the cap, which refuses what Go
// reads, so nothing in the answer is believed here either. The same answer under the cap
// is read as Go reads it.
#[test]
fn an_error_answer_past_the_value_cap_is_believed_in_nothing() {
    use plimsoll_client::answer::error_from_wire;
    use plimsoll_client::json::MAX_VALUES;
    let small = r#"{"code":"internal","message":"m","details":[null]}"#;
    let e = error_from_wire(500, small.as_bytes(), true, Some("request"));
    assert_eq!(e.not_dispatched, None, "a null detail believes nothing");
    let big =
        format!("{{\"code\":\"internal\",\"message\":\"m\",\"details\":[null],\"x\":[{}0]}}", "0,".repeat(MAX_VALUES));
    let e = error_from_wire(500, big.as_bytes(), true, Some("request"));
    assert_eq!(e.not_dispatched, None, "an answer past the value cap believed its header's mark");
    assert_eq!(e.code, "unknown", "the code is the HTTP status's (500 is unknown in Connect)");
    // Past the cap without a null detail: still not read as Go reads it, so not believed.
    let big = format!("{{\"code\":\"internal\",\"message\":\"m\",\"x\":[{}0]}}", "0,".repeat(MAX_VALUES));
    assert_eq!(error_from_wire(500, big.as_bytes(), true, Some("request")).not_dispatched, None);
}
