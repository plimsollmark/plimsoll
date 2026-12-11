// The Rust readers against Go's own, input by input: testdata/reference.json holds answers
// and what Go read from each (written by testdata/reference.go, with protojson, Go's
// protobuf decoder and the Go client itself), or that Go refused. The rule each test holds:
// this client may refuse more than Go does, never accept what Go refuses, and never read a
// different value.

// Test code: the comparisons read better long and in one place.
#![allow(clippy::too_many_lines, clippy::similar_names)]

mod common;

use common::{list, load, text};
use plimsoll_client::answer::{Detail, FOLD, decode_detail, error_from_wire};
use plimsoll_client::json::{self, Value};
use plimsoll_client::record::{record_digest, request_digest, result_digest};
use plimsoll_client::schema::{self, Kind};
use plimsoll_client::tables::{REFUSAL_NAMES, SESSION_END_NAMES};
use plimsoll_client::wire::{
    AttachAnswer, CloseAnswer, Describe, Record, Request, Response, SessionInfo, SessionRunAnswer, proto_name,
};

fn table() -> Value {
    load("clients/rust/testdata/reference.json")
}

/// What this client refuses that Go reads, one line each, held to the list in
/// `testdata/<file>` so that every such refusal is one someone chose: a rule deleted or a new
/// one added changes the list and fails the test. `PLIMSOLL_RUST_WRITE_REFUSED=1` rewrites
/// the list instead, for a change that means to move it.
fn held_to(file: &str, mut got: Vec<String>) {
    got.sort();
    let path = common::root().join("clients/rust/testdata").join(file);
    if std::env::var("PLIMSOLL_RUST_WRITE_REFUSED").as_deref() == Ok("1") {
        std::fs::write(&path, got.join("\n") + "\n").unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let want: Vec<&str> = want.lines().collect();
    let gone: Vec<&&str> = want.iter().filter(|w| !got.iter().any(|g| g == **w)).collect();
    let new: Vec<&String> = got.iter().filter(|g| !want.contains(&g.as_str())).collect();
    assert!(
        gone.is_empty() && new.is_empty(),
        "{file}: what this client refuses beyond Go changed.\nNo longer refused here:\n{gone:#?}\nNewly refused here:\n{new:#?}"
    );
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn kind_name(k: &Kind) -> (&'static str, &'static str) {
    match k {
        Kind::Int32 => ("int32", ""),
        Kind::Uint32 => ("uint32", ""),
        Kind::Int64 => ("int64", ""),
        Kind::Uint64 => ("uint64", ""),
        Kind::Bool => ("bool", ""),
        Kind::Str => ("string", ""),
        Kind::Bytes => ("bytes", ""),
        Kind::Double => ("double", ""),
        Kind::Enum(e) => ("enum", e.name),
        Kind::Message(m) => ("message", m.name),
    }
}

#[test]
fn the_schema_is_the_one_go_generates_from_the_proto() {
    let t = table();
    let want = list(&t, "schema");
    assert_eq!(schema::MESSAGES.len(), want.len(), "messages");
    for (m, w) in schema::MESSAGES.iter().zip(want) {
        assert_eq!(m.name, text(w, "name"));
        let fields = list(w, "fields");
        assert_eq!(m.fields.len(), fields.len(), "{}", m.name);
        for (f, wf) in m.fields.iter().zip(fields) {
            let at = format!("{}.{}", m.name, f.name);
            assert_eq!(Some(&Value::Number(f.number.to_string())), wf.get("number"), "{at}");
            assert_eq!(f.name, text(wf, "name"), "{at}");
            assert_eq!(f.json, text(wf, "json"), "{at}");
            let (kind, ty) = kind_name(&f.kind);
            assert_eq!(kind, text(wf, "kind"), "{at}");
            assert_eq!(ty, wf.get("type").and_then(Value::as_str).unwrap_or(""), "{at}");
            assert_eq!(Some(&Value::Bool(f.repeated)), wf.get("repeated"), "{at}");
            assert_eq!(f.oneof, wf.get("oneof").and_then(Value::as_str).unwrap_or(""), "{at}");
            // The readers find a field's proto name from its JSON name.
            assert_eq!(proto_name(f.json), f.name, "{at}");
        }
    }
    let enums = list(&t, "enums");
    assert_eq!(schema::ENUMS.len(), enums.len());
    for (e, w) in schema::ENUMS.iter().zip(enums) {
        assert_eq!(e.name, text(w, "name"));
        let vals: Vec<&str> = list(w, "values").iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(e.values, vals.as_slice(), "{}", e.name);
    }
    let fold: Vec<String> = FOLD.iter().map(|(r, a)| format!("{:04x}={a}", u32::from(*r))).collect();
    let want_fold: Vec<&str> = list(&t, "fold").iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(fold, want_fold, "the runes encoding/json folds to an ASCII letter");
    eprintln!("schema: {} messages and {} enums as Go generates them", want.len(), enums.len());
}

fn info_debug(i: &SessionInfo) -> String {
    format!(
        "{:?}",
        (
            &i.session_id,
            &i.session,
            &i.sandbox,
            &i.isolation,
            i.expires_unix_ms,
            i.idle_timeout_ms,
            &i.software_identity,
            &i.isolation_qualification,
            i.generation,
            &i.minimum_isolation,
            &i.software_rule
        )
    )
}

/// What this client read from one answer, as text to compare, and its digests by the names
/// reference.go gives them.
type Reading = (String, Vec<(&'static str, String)>);

fn read(top: &str, v: &Value) -> Result<Reading, String> {
    let e = |m: plimsoll_client::wire::Malformed| m.to_string();
    let run = |r: &Response, prefix: &'static str, d: &mut Vec<(&'static str, String)>| {
        let (res, rec) = if prefix.is_empty() { ("result", "record") } else { ("run.result", "run.record") };
        d.push((res, result_digest(r, plimsoll_client::tables::RECORD_VERSION)));
        if let Some(x) = &r.record {
            d.push((rec, record_digest(x)));
        }
    };
    let mut d = Vec::new();
    let text = match top {
        "plimsoll.v1.RunResponse" => {
            let r = Response::from_json(v).map_err(e)?;
            run(&r, "", &mut d);
            format!("{r:?}")
        }
        "plimsoll.v1.RunRecord" => {
            let r = Record::from_json(v).map_err(e)?;
            d.push(("record", record_digest(&r)));
            format!("{r:?}")
        }
        "plimsoll.v1.SessionRunResponse" => {
            let r = SessionRunAnswer::from_json(v).map_err(e)?;
            if let Some(x) = &r.run {
                run(x, "run.", &mut d);
            }
            format!("{r:?}")
        }
        "plimsoll.v1.OpenSessionResponse" => info_debug(&SessionInfo::from_json(v).map_err(e)?),
        "plimsoll.v1.AttachSessionResponse" => {
            let a = AttachAnswer::from_json(v).map_err(e)?;
            if let Some(x) = &a.lost_record {
                d.push(("lost.record", record_digest(x)));
            }
            format!("{:?} {:?} {:?}", a.info.as_ref().map(info_debug), a.head, a.lost_record)
        }
        "plimsoll.v1.CloseSessionResponse" => format!("{:?}", CloseAnswer::from_json(v).map_err(e)?),
        "plimsoll.v1.DescribeResponse" => format!("{:?}", Describe::from_json(v).map_err(e)?),
        "plimsoll.v1.RunRequest" | "plimsoll.v1.SessionRunRequest" => {
            let r = Request::from_json(v, top == "plimsoll.v1.SessionRunRequest").map_err(e)?;
            d.push(("request", request_digest(&r)));
            format!("{r:?}")
        }
        _ => panic!("a top this test does not know: {top}"),
    };
    Ok((text, d))
}

#[test]
fn every_answer_reads_as_protojson_reads_it_or_is_refused() {
    let t = table();
    let entries = list(&t, "messages");
    let (mut agree, mut both_refuse, mut stricter) = (0, 0, Vec::new());
    let mut wrong = Vec::new();
    for m in entries {
        let name = text(m, "name");
        let top = text(m, "top");
        let input = match m.get("input_hex") {
            Some(Value::String(h)) => unhex(h),
            _ => text(m, "input").as_bytes().to_vec(),
        };
        let mine = json::parse_bytes(&input).map_err(|e| e.to_string()).and_then(|v| read(top, &v));
        match (m.get("go"), mine) {
            (Some(Value::Null), Err(_)) => both_refuse += 1,
            (Some(Value::Null), Ok((got, _))) => {
                wrong.push(format!("{top} {name}: Go refuses it, this client read {got}"));
            }
            (Some(Value::String(_)), Err(why)) => stricter.push(format!("{top} {name}: {why}")),
            (Some(Value::String(go)), Ok((got, digests))) => {
                let (want, _) = read(top, &json::parse(go).unwrap())
                    .unwrap_or_else(|why| panic!("{top} {name}: Go's own form of its reading is refused: {why}"));
                if got != want {
                    wrong.push(format!("{top} {name}: Go read {want}, this client read {got}"));
                    continue;
                }
                let go_digests = m.get("digests");
                for (k, mine) in &digests {
                    match go_digests.and_then(|g| g.get(k)).and_then(Value::as_str) {
                        Some("panic") => {}
                        Some(g) if g == mine => {}
                        other => wrong.push(format!("{top} {name}: the {k} digest is {mine}, Go's {other:?}")),
                    }
                }
                agree += 1;
            }
            (other, _) => panic!("{name}: go is {other:?}"),
        }
    }
    assert!(wrong.is_empty(), "{} readings differ from Go's:\n{}", wrong.len(), wrong.join("\n"));
    assert!(entries.len() > 9000, "only {} answers", entries.len());
    eprintln!(
        "reference.json: {} answers; {agree} read as protojson reads them (digests equal), {both_refuse} refused by both, {} refused here that protojson reads",
        entries.len(),
        stricter.len()
    );
    held_to("reference-refused-answers.txt", stricter);
}

// The schema check alone, without the readers after it, refuses every answer Go refuses
// that is JSON at all, so each of its rules is held by a test of its own, though a reader
// after it repeats some of them (a boolean's type, one result per answer).
#[test]
fn the_schema_check_alone_refuses_what_protojson_refuses() {
    let t = table();
    let mut n = 0;
    let mut accepted = Vec::new();
    for m in list(&t, "messages") {
        if m.get("go") != Some(&Value::Null) {
            continue;
        }
        let input = match m.get("input_hex") {
            Some(Value::String(h)) => unhex(h),
            _ => text(m, "input").as_bytes().to_vec(),
        };
        let Ok(v) = json::parse_bytes(&input) else { continue };
        let top = text(m, "top");
        let msg = schema::MESSAGES.iter().find(|x| x.name == top).expect("a top in the schema");
        if schema::check(&v, msg).is_ok() {
            accepted.push(format!("{top} {}", text(m, "name")));
        }
        n += 1;
    }
    assert!(accepted.is_empty(), "the schema check let through what Go refuses:\n{}", accepted.join("\n"));
    eprintln!("schema check: {n} answers Go refuses, each refused by the check alone");
}

/// Go's reading of a detail, from its canonical JSON form, as the decoder's own type.
fn go_detail(kind: &str, go: &str) -> Detail {
    let v = json::parse(go).unwrap();
    let reason = |e: &schema::Enum| -> i32 {
        match v.get("reason") {
            None => 0,
            Some(Value::String(n)) => i32::try_from(e.values.iter().position(|x| x == n).unwrap()).unwrap(),
            Some(Value::Number(n)) => n.parse().unwrap(),
            Some(other) => panic!("{other:?}"),
        }
    };
    match kind {
        "plimsoll.v1.NotDispatched" => Detail::NotDispatched {
            reason: reason(&schema::NOT_DISPATCHED_REASON),
            limit: match v.get("limit") {
                None => 0,
                Some(Value::String(n)) => {
                    i32::try_from(schema::CAPACITY_LIMIT.values.iter().position(|x| x == n).unwrap()).unwrap()
                }
                Some(Value::Number(n)) => n.parse().unwrap(),
                Some(other) => panic!("{other:?}"),
            },
        },
        "plimsoll.v1.SessionHeadMismatch" => Detail::HeadMismatch(v.get("head").map(|h| {
            let n = |k: &str| match h.get(k) {
                Some(Value::String(s) | Value::Number(s)) => s.parse().unwrap(),
                _ => 0,
            };
            plimsoll_client::wire::Head {
                generation: n("generation"),
                calls: n("calls"),
                last_record_sha256: h.get("lastRecordSha256").and_then(Value::as_str).unwrap_or("").to_owned(),
            }
        })),
        "plimsoll.v1.SessionEnded" => Detail::SessionEnded {
            reason: reason(&schema::SESSION_END),
            detail: v.get("detail").and_then(Value::as_str).unwrap_or("").to_owned(),
        },
        "plimsoll.v1.UnansweredCall" => {
            Detail::Unanswered(v.get("record").map(|r| Box::new(Record::from_json(r).unwrap())))
        }
        _ => panic!("{kind}"),
    }
}

#[test]
fn every_detail_decodes_as_gos_protobuf_decoder_decodes_it_or_is_refused() {
    let t = table();
    let entries = list(&t, "details");
    let (mut agree, mut both_refuse, mut stricter) = (0, 0, Vec::new());
    let mut wrong = Vec::new();
    for d in entries {
        let (name, kind) = (text(d, "name"), text(d, "type"));
        let mine = decode_detail(kind, &unhex(text(d, "hex"))).expect("a kind this client reads");
        match (d.get("go"), mine) {
            (Some(Value::Null), Err(())) => both_refuse += 1,
            (Some(Value::Null), Ok(got)) => {
                wrong.push(format!("{kind} {name}: Go refuses it, this client read {got:?}"));
            }
            (Some(Value::String(_)), Err(())) => stricter.push(format!("{kind} {name}")),
            (Some(Value::String(go)), Ok(got)) => {
                let want = go_detail(kind, go);
                if got == want {
                    agree += 1;
                } else {
                    wrong.push(format!("{kind} {name}: Go read {want:?}, this client read {got:?}"));
                }
            }
            (other, _) => panic!("{name}: go is {other:?}"),
        }
    }
    assert!(wrong.is_empty(), "{} details differ from Go's:\n{}", wrong.len(), wrong.join("\n"));
    eprintln!(
        "reference.json: {} details; {agree} decoded as Go decodes them, {both_refuse} refused by both, {} refused here that Go decodes",
        entries.len(),
        stricter.len()
    );
    held_to("reference-refused-details.txt", stricter);
}

/// Connect's code for an HTTP status with no readable body.
fn status_code(status: u16) -> &'static str {
    match status {
        400 => "internal",
        401 => "unauthenticated",
        403 => "permission_denied",
        404 => "unimplemented",
        429 | 502..=504 => "unavailable",
        _ => "unknown",
    }
}

#[test]
fn every_error_answer_reads_as_the_go_client_reads_it_or_states_nothing() {
    let t = table();
    let entries = list(&t, "errors");
    let (mut agree, mut nothing) = (0, Vec::new());
    let mut wrong = Vec::new();
    for a in entries {
        let name = text(a, "name");
        let status = u16::try_from(match a.get("status") {
            Some(Value::Number(s)) => s.parse::<u32>().unwrap(),
            _ => panic!("no status"),
        })
        .unwrap();
        let body = match a.get("body_hex") {
            Some(Value::String(h)) => unhex(h),
            _ => a.get("body").and_then(Value::as_str).unwrap_or("").as_bytes().to_vec(),
        };
        let bound = a.get("unbound") != Some(&Value::Bool(true));
        // The HTTP reader trims spaces and tabs around a header's value, as Go's does.
        let mark = a.get("mark").and_then(Value::as_str).map(|m| m.trim_matches([' ', '\t']));
        let e = error_from_wire(status, &body, bound, mark);
        let mine = (
            e.code.clone(),
            e.not_dispatched.clone(),
            e.session_ended.clone(),
            e.unanswered.as_deref().map(|r| format!("{r:?}")),
        );
        let states_nothing = e.not_dispatched.is_none() && e.session_ended.is_none() && e.unanswered.is_none();
        if a.get("go_panics") == Some(&Value::Bool(true)) {
            // The Go client fails on this answer (a detail given as JSON null); this one must
            // believe nothing in it.
            if states_nothing {
                nothing.push(format!("{name} (the Go client panics)"));
            } else {
                wrong.push(format!("{name}: the Go client panics, this client read {mine:?}"));
            }
            continue;
        }
        let go_nd = a.get("not_dispatched").and_then(Value::as_str).map(str::to_owned);
        // The Go client does not keep the record of a call marked not dispatched.
        let go_record = match (&go_nd, a.get("unanswered")) {
            (None, Some(Value::String(r))) if r != "null" => {
                Some(format!("{:?}", Record::from_json(&json::parse(r).unwrap()).unwrap()))
            }
            _ => None,
        };
        let go = (
            text(a, "code").to_owned(),
            go_nd,
            a.get("session_ended").and_then(Value::as_str).map(str::to_owned),
            go_record,
        );
        if mine == go {
            agree += 1;
        } else if states_nothing && e.code == status_code(status) && e.message.ends_with(UNLIKE_GO) {
            nothing.push(name.to_owned());
        } else {
            wrong.push(format!("{name}: the Go client read {go:?}, this client read {mine:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} error answers differ from the Go client's reading:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(REFUSAL_NAMES.len() == 8 && SESSION_END_NAMES.len() == 11);
    eprintln!(
        "reference.json: {} error answers; {agree} read as the Go client reads them, {} where this client believes nothing",
        entries.len(),
        nothing.len()
    );
    held_to("reference-believes-nothing.txt", nothing);
}

/// The end of the message of an answer this client reads as one it cannot read the way Go's
/// client does (`answer::error_from_wire`).
const UNLIKE_GO: &str = "(an answer this client cannot read as Go's client does; nothing in it is believed)";
