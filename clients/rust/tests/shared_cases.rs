// The shared cases every plimsoll client answers (internal/clientcases), run through this
// crate's own checks, each verdict written down as one JSON line in the file
// PLIMSOLL_CASE_VERDICTS names. Under `go test ./clients/rust` (make rust-suite) the judge reads
// that file after this suite and fails a case this suite skipped, or answered otherwise than
// the case's file states. Unset, as when this suite runs alone, nothing is written, and the
// verdicts a case's own file states are asserted here where it states one.
//
// The paths this client has: digest, states-only, decode, qualification, meets, checkpoint,
// error-answer, session-unanswered, attach-lost, answer, lost-answer and files-call (against
// the files daemon of internal/clientsuite, which PLIMSOLL_FILES_URL names: under `go test
// ./clients/rust` it is served; run alone, with the variable unset, that test says so and
// checks nothing), and cut-answer and answer-status (through this client's own HTTP stack,
// against one cut daemon per answer, which PLIMSOLL_CUT_URLS names by answer path). The
// other paths (attach against the liar, base URLs, durations, the unreachable port, a
// rejected open's close) are not run here and no verdict is judged for them;
// clients/rust/tests/sessions.rs and fake_daemon.rs cover some of the same behavior with
// daemons of their own.

mod common;

use std::io::Write as _;

use common::{list, load, published, text};
use plimsoll_client::answer::error_from_wire;
use plimsoll_client::client::{Client, Error};
use plimsoll_client::json::Value;
use plimsoll_client::record::{
    Chain, check_lost_answer, check_session_call, check_stored, check_unanswered, meets, record_digest, request_digest,
    result_digest, session_fingerprint, valid_qualification,
};
use plimsoll_client::session::{Checkpoint, FilesScope, OpenOptions, lost_record};
use plimsoll_client::tables::{FILES_ENTRY_TYPE_NAMES, FILES_ERROR_NAMES, OUTCOME_NAMES};
use plimsoll_client::wire::{FilesAnswer, FilesOp, FilesResult, Record, Request, Response, quote};

/// Writes down what this client said about one case on one path. `says` is JSON text.
fn verdict(id: &str, path: &str, says: &str) {
    let Ok(file) = std::env::var("PLIMSOLL_CASE_VERDICTS") else { return };
    let line = format!("{{\"id\":{},\"path\":{},\"says\":{says}}}\n", quote(id), quote(path));
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(file).expect("the verdict file");
    f.write_all(line.as_bytes()).expect("a verdict written");
}

fn say_text(id: &str, path: &str, says: &str) {
    verdict(id, path, &quote(says));
}

/// The verdict on a check: "accept" for none, else the outcome a caller acts on and the kind
/// of rule that failed. Every record or answer refusal here means the call may have run.
fn says<E>(r: &Result<(), (&'static str, E)>) -> String {
    match r {
        Ok(()) => "accept".into(),
        Err((check, _)) => format!("may_have_run/{check}"),
    }
}

fn refusal<T>(r: Result<T, plimsoll_client::record::Refused>) -> Result<(), (&'static str, String)> {
    r.map(drop).map_err(|e| (e.check.name(), e.why))
}

fn malformed<T>(r: Result<T, plimsoll_client::wire::Malformed>) -> Result<T, (&'static str, String)> {
    r.map_err(|m| ("malformed", m.0))
}

fn record_version(v: &Value) -> u32 {
    match v.get("recordVersion") {
        Some(Value::Number(n)) => n.parse().expect("a record version"),
        _ => 5,
    }
}

fn record_of(v: &Value) -> Record {
    let mut r = Record::from_json(v.get("record").unwrap()).unwrap_or_else(|e| panic!("{}: {e}", text(v, "name")));
    if r.sha256.is_empty() {
        text(v, "sha256").clone_into(&mut r.sha256);
    }
    r
}

/// One file's digest vectors, under the ids the account gives them.
fn digest_vectors(prefix: &str, g: &Value) -> usize {
    let mut n = 0;
    for v in list(g, "requests") {
        let session = text(v, "kind") == "session";
        let req = Request::from_json(v.get("request").unwrap(), session).unwrap();
        let got = request_digest(&req);
        assert_eq!(got, text(v, "sha256"), "{prefix}{}", text(v, "name"));
        say_text(&format!("{prefix}requests/{}", text(v, "name")), "digest", &got);
        n += 1;
    }
    for v in list(g, "results") {
        let resp = Response::from_json(v.get("response").unwrap()).unwrap();
        let got = result_digest(&resp, record_version(v));
        assert_eq!(got, text(v, "sha256"), "{prefix}{}", text(v, "name"));
        say_text(&format!("{prefix}results/{}", text(v, "name")), "digest", &got);
        n += 1;
    }
    for v in list(g, "records") {
        let r = record_of(v);
        let got = record_digest(&r);
        assert_eq!(got, text(v, "sha256"), "{prefix}{}", text(v, "name"));
        say_text(&format!("{prefix}records/{}", text(v, "name")), "digest", &got);
        let check = says(&refusal(check_stored(&r)));
        assert_eq!(check, "accept", "{prefix}{}", text(v, "name"));
        say_text(&format!("{prefix}records/{}/check", text(v, "name")), "states-only", &check);
        n += 1;
    }
    for v in list(g, "sessionFingerprints") {
        let got = session_fingerprint(text(v, "sessionId"));
        assert_eq!(got, text(v, "sha256"), "{prefix}{}", text(v, "name"));
        say_text(&format!("{prefix}sessionFingerprints/{}", text(v, "name")), "digest", &got);
        n += 1;
    }
    n
}

#[test]
fn the_golden_and_published_vectors() {
    let g = load("record/testdata/golden.json");
    let mut n = digest_vectors("golden/", &g);
    assert!(n >= 15, "a vector was dropped from the golden file");
    for (name, f) in published() {
        let prefix = format!("published/{}/", name.trim_end_matches("-golden.json"));
        n += digest_vectors(&prefix, &f);
    }
    // The records every reader must refuse, whose digests match their fields.
    for v in list(&g, "refused") {
        let r = record_of(v);
        assert_eq!(record_digest(&r), text(v, "sha256"), "{}", text(v, "name"));
        let got = says(&refusal(check_stored(&r)));
        assert_eq!(got, "may_have_run/mismatch", "{}", text(v, "name"));
        say_text(&format!("golden/refused/{}", text(v, "name")), "states-only", &got);
    }
    // Records of the retired versions 1 to 3, as their releases signed them: refused as
    // retired, not as forged.
    for v in list(&g, "retired") {
        let got = says(&refusal(check_stored(&record_of(v))));
        assert_eq!(got, "may_have_run/retired", "{}", text(v, "name"));
        say_text(&format!("golden/retired/{}", text(v, "name")), "states-only", &got);
    }
    for v in list(&g, "malformed") {
        let got = match Record::from_json(v.get("record").unwrap()) {
            Ok(_) => "accept".to_owned(),
            Err(_) => "may_have_run/malformed".to_owned(),
        };
        assert_eq!(got, "may_have_run/malformed", "{}", text(v, "name"));
        say_text(&format!("golden/malformed/{}", text(v, "name")), "decode", &got);
    }
    for v in list(&g, "qualifications") {
        let ok = valid_qualification(text(v, "text"));
        assert_eq!(ok, v.get("valid") == Some(&Value::Bool(true)), "{}", text(v, "name"));
        say_text(
            &format!("golden/qualifications/{}", text(v, "name")),
            "qualification",
            if ok { "valid" } else { "invalid" },
        );
    }
    for v in list(&g, "meets") {
        let ok = meets(text(v, "tier"), text(v, "floor"));
        assert_eq!(ok, v.get("meets") == Some(&Value::Bool(true)));
        let id = format!("golden/meets/{}|{}", text(v, "tier"), text(v, "floor"));
        say_text(&id, "meets", if ok { "meets" } else { "below" });
    }
    eprintln!("shared cases: {n} digest vectors and the record cases of golden.json");
}

#[test]
fn the_checkpoint_vectors() {
    let f = load("internal/clientsuite/testdata/checkpoint-vectors.json");
    for v in list(&f, "valid") {
        let cp = Checkpoint::parse(text(v, "json")).unwrap_or_else(|e| panic!("{}: {e}", text(v, "name")));
        assert_eq!(Checkpoint::parse(&cp.to_json().unwrap()).unwrap(), cp, "{}", text(v, "name"));
        say_text(&format!("checkpoint/valid/{}", text(v, "name")), "checkpoint", "parsed");
    }
    for v in list(&f, "invalid") {
        assert!(Checkpoint::parse(text(v, "json")).is_err(), "{} was accepted", text(v, "name"));
        say_text(&format!("checkpoint/invalid/{}", text(v, "name")), "checkpoint", "refused");
    }
}

#[test]
fn the_daemons_error_answers() {
    let f = load("protocol/testdata/answers.json");
    let answers = list(&f, "answers");
    assert!(answers.len() >= 10);
    for a in answers {
        let status = match a.get("status") {
            Some(Value::Number(s)) => u16::try_from(s.parse::<u32>().unwrap()).unwrap(),
            _ => panic!("no status"),
        };
        let mark = a.get("mark").and_then(Value::as_str).filter(|m| !m.is_empty());
        let e = error_from_wire(status, text(a, "body").as_bytes(), text(a, "echo") == "match", mark);
        // The wait a capacity refusal states, in whole milliseconds.
        let retry_after_ms = e.retry_after().map_or(0, |d| d.as_millis());
        let says = format!(
            "{{\"code\":{},\"notDispatched\":{},\"sessionEnded\":{},\"answerNotBound\":{},\"capacityLimit\":{},\"retryAfterMs\":{}}}",
            quote(&e.code),
            quote(e.not_dispatched.as_deref().unwrap_or("")),
            quote(e.session_ended.as_deref().unwrap_or("")),
            e.answer_not_bound,
            quote(e.capacity_limit()),
            retry_after_ms
        );
        let want = a.get("expect").unwrap();
        assert_eq!(text(want, "code"), e.code, "{}", text(a, "name"));
        assert_eq!(text(want, "notDispatched"), e.not_dispatched.as_deref().unwrap_or(""), "{}", text(a, "name"));
        assert_eq!(text(want, "sessionEnded"), e.session_ended.as_deref().unwrap_or(""), "{}", text(a, "name"));
        assert_eq!(text(want, "capacityLimit"), e.capacity_limit(), "{}", text(a, "name"));
        let want_wait = match want.get("retryAfterMs") {
            Some(Value::Number(n)) => n.parse::<u128>().unwrap(),
            other => panic!("{}: retryAfterMs {other:?}", text(a, "name")),
        };
        assert_eq!(want_wait, retry_after_ms, "{}", text(a, "name"));
        verdict(&format!("answers/{}", text(a, "name")), "error-answer", &says);
    }
}

/// The cut daemons' URLs by answer path (`PLIMSOLL_CUT_URLS`, a JSON object that
/// `clients/rust/client_test.go` serves: one daemon per shared cut or status answer, each
/// answering every request with that answer), or None when this suite runs alone.
fn cut_urls(what: &str) -> Option<Value> {
    let Ok(urls) = std::env::var("PLIMSOLL_CUT_URLS") else {
        assert!(
            std::env::var("PLIMSOLL_CASE_VERDICTS").is_err(),
            "PLIMSOLL_CUT_URLS names no cut daemons, and the verdicts would miss the {what}"
        );
        eprintln!("PLIMSOLL_CUT_URLS is not set: no cut daemons, nothing checked (go test ./clients/rust serves them)");
        return None;
    };
    Some(plimsoll_client::json::parse(&urls).expect("PLIMSOLL_CUT_URLS is a JSON object"))
}

/// What a Describe through this client's own HTTP stack said: "accepted", or the error's
/// code and its not-dispatched mark (empty for none), as JSON.
fn describe_says(url: &str) -> String {
    let client = Client::new(url).unwrap().with_timeout(std::time::Duration::from_secs(20));
    match client.describe() {
        Ok(_) => quote("accepted"),
        Err(e) => {
            let mark = match &e {
                Error::Call(c) => c.not_dispatched.clone().unwrap_or_default(),
                _ => String::new(),
            };
            format!("{{\"code\":{},\"notDispatched\":{}}}", quote(e.code()), quote(&mark))
        }
    }
}

#[test]
fn the_status_answers_through_this_clients_own_http_stack() {
    let f = load("internal/clientsuite/testdata/status-answers.json");
    let answers = list(&f, "answers");
    assert!(answers.len() >= 8, "only {} status answers", answers.len());
    let Some(urls) = cut_urls("status answers") else { return };
    let mut wrong = Vec::new();
    for a in answers {
        let url = urls.get(text(a, "path")).and_then(Value::as_str).expect("a cut daemon for the answer");
        let got = describe_says(url);
        verdict(&format!("status-answers/{}", text(a, "name")), "answer-status", &got);
        if !same(&plimsoll_client::json::parse(&got).unwrap(), a.get("expect").unwrap()) {
            wrong.push(format!("{}: {got}", text(a, "name")));
        }
    }
    assert!(wrong.is_empty(), "status answers read otherwise than the file states: {wrong:#?}");
}

#[test]
fn the_cut_answers_through_this_clients_own_http_stack() {
    let f = load("internal/clientsuite/testdata/cut-answers.json");
    let answers = list(&f, "answers");
    assert!(answers.len() >= 10, "only {} cut answers", answers.len());
    let Some(urls) = cut_urls("cut answers") else { return };
    let mut wrong = Vec::new();
    for a in answers {
        let url = urls.get(text(a, "path")).and_then(Value::as_str).expect("a cut daemon for the answer");
        let got = describe_says(url);
        verdict(&format!("cut-answers/{}", text(a, "name")), "cut-answer", &got);
        if !same(&plimsoll_client::json::parse(&got).unwrap(), a.get("expect").unwrap()) {
            wrong.push(format!("{}: {got}", text(a, "name")));
        }
    }
    assert!(wrong.is_empty(), "cut answers read otherwise than the file states: {wrong:#?}");
}

/// The chain a record continues, for a check that leaves the chain to the session.
fn chain_before(r: &Record) -> Chain {
    Chain { fingerprint: r.session.clone(), sequence: r.sequence.wrapping_sub(1), last: r.previous_sha256.clone() }
}

fn number(v: &Value, key: &str) -> u64 {
    match v.get(key) {
        Some(Value::String(s) | Value::Number(s)) => s.parse().unwrap(),
        _ => 0,
    }
}

/// An answered call's response against the request sent and the chain it continues.
fn answer_says(inp: &Value) -> String {
    let session = inp.get("request").and_then(|r| r.get("sessionId")).is_some();
    let go = || -> Result<(), (&'static str, String)> {
        let req = malformed(Request::from_json(inp.get("request").unwrap(), session))?;
        let resp = malformed(Response::from_json(inp.get("response").unwrap()))?;
        let chain = inp.get("chain").unwrap();
        let chain = Chain {
            fingerprint: text(chain, "session").to_owned(),
            sequence: number(chain, "calls"),
            last: text(chain, "last").to_owned(),
        };
        refusal(check_session_call(&req, &resp, &chain))
    };
    says(&go())
}

/// The same response as an attach's lost answer, against its own record.
fn lost_answer_says(inp: &Value) -> String {
    let go = || -> Result<(), (&'static str, String)> {
        let resp = malformed(Response::from_json(inp.get("response").unwrap()))?;
        let Some(record) = resp.record.clone() else { return Err(("no_record", String::new())) };
        refusal(check_lost_answer(&resp, &record))
    };
    says(&go())
}

fn unanswered_says(inp: &Value) -> String {
    let go = || -> Result<(), (&'static str, String)> {
        let req = malformed(Request::from_json(inp.get("request").unwrap(), true))?;
        let rec = malformed(Record::from_json(inp.get("record").unwrap()))?;
        refusal(check_unanswered(&req, &rec, &chain_before(&rec)))
    };
    says(&go())
}

fn attach_lost_says(inp: &Value) -> String {
    let cp = Checkpoint::parse(text(inp, "checkpoint")).expect("a case's checkpoint");
    let go = || -> Result<(), (&'static str, String)> {
        let rec = malformed(Record::from_json(inp.get("record").unwrap()))?;
        // Every problem an attach finds in the lost call's record is a broken chain.
        lost_record(&cp, text(inp, "lost"), rec).map(drop).map_err(|why| ("chain", why))
    };
    says(&go())
}

#[test]
fn the_record_cases_on_every_path() {
    let f = load("internal/clientcases/testdata/records.json");
    let cases = list(&f, "cases");
    assert!(!cases.is_empty(), "no record cases");
    for c in cases {
        let inp = c.get("input").unwrap();
        let id = text(c, "id");
        for path in list(c, "paths").iter().filter_map(Value::as_str) {
            let got = match path {
                "session-unanswered" => unanswered_says(inp),
                "attach-lost" => attach_lost_says(inp),
                "answer" => answer_says(inp),
                "lost-answer" => lost_answer_says(inp),
                _ => continue, // a path this client does not have (stored is Go's)
            };
            let want = text(c.get("expect").unwrap(), path);
            assert_eq!(got, want, "{id} on {path}");
            say_text(id, path, &got);
        }
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter()
        .map(|x| {
            char::from_digit(u32::from(x >> 4), 16)
                .into_iter()
                .chain(char::from_digit(u32::from(x & 15), 16))
                .collect::<String>()
        })
        .collect()
}

fn unhex(v: &Value, key: &str) -> Vec<u8> {
    unhex_str(text(v, key))
}

fn flag_of(v: &Value, key: &str) -> bool {
    v.get(key) == Some(&Value::Bool(true))
}

fn mode_of(name: &str) -> i32 {
    match name {
        "replace" => 1,
        "create_only" => 2,
        "append" => 3,
        _ => panic!("a case names the write mode {name:?}"),
    }
}

/// A case's call (bytes in hex) as this client's operation.
fn operation(c: &Value) -> FilesOp {
    let n = |k: &str| number(c, k);
    let u32_of = |k: &str| u32::try_from(n(k)).expect("a u32");
    let paths = |k: &str| {
        c.get(k).and_then(Value::as_array).expect("paths").iter().map(|p| unhex_str(p.as_str().unwrap())).collect()
    };
    match text(c, "op") {
        "stat" => FilesOp::Stat { path: unhex(c, "path") },
        "read" => FilesOp::Read { path: unhex(c, "path"), offset: n("offset"), max_bytes: u32_of("max_bytes") },
        "write" => FilesOp::Write {
            path: unhex(c, "path"),
            content: unhex(c, "content"),
            mode: mode_of(text(c, "mode")),
            make_parents: flag_of(c, "make_parents"),
        },
        "list" => FilesOp::List {
            path: unhex(c, "path"),
            recursive: flag_of(c, "recursive"),
            glob: unhex(c, "match"),
            after: unhex(c, "after"),
            budget_bytes: u32_of("budget_bytes"),
        },
        "read_many" => FilesOp::ReadMany {
            paths: paths("paths"),
            max_bytes_each: u32_of("max_bytes_each"),
            budget_bytes: u32_of("budget_bytes"),
        },
        "make_dir" => FilesOp::MakeDir { path: unhex(c, "path"), parents: flag_of(c, "parents") },
        "remove" => FilesOp::Remove { path: unhex(c, "path"), dir: flag_of(c, "dir") },
        "rename" => {
            FilesOp::Rename { from_path: unhex(c, "from"), to_path: unhex(c, "to"), replace: flag_of(c, "replace") }
        }
        "join" => FilesOp::Join {
            path: unhex(c, "path"),
            pieces: paths("pieces"),
            mode: mode_of(text(c, "mode")),
            make_parents: flag_of(c, "make_parents"),
            sha256: unhex(c, "sha256"),
        },
        other => panic!("a case names the operation {other:?}"),
    }
}

fn unhex_str(t: &str) -> Vec<u8> {
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).expect("hex")).collect()
}

fn name_of(names: &[&str], n: i32) -> String {
    quote(names.get(usize::try_from(n).expect("a small enum")).copied().expect("a named enum value"))
}

/// A file call's result as the shared cases state it: words, and bytes in hex.
fn answer_json(r: &FilesResult) -> String {
    let head = format!(
        "\"outcome\":{},\"error\":{},\"errno\":{},\"op\":{}",
        name_of(&OUTCOME_NAMES, r.outcome),
        name_of(&FILES_ERROR_NAMES, r.error),
        quote(&r.errno),
        quote(r.answer.word())
    );
    let tail = match &r.answer {
        FilesAnswer::Stat { kind, size, mode } => {
            format!(",\"type\":{},\"size\":{size},\"mode\":{mode}", name_of(&FILES_ENTRY_TYPE_NAMES, *kind))
        }
        FilesAnswer::Read { content, size_at_open } => {
            format!(",\"content\":{},\"size_at_open\":{size_at_open}", quote(&hex_of(content)))
        }
        FilesAnswer::Write { written } | FilesAnswer::Join { written } => format!(",\"written\":{written}"),
        FilesAnswer::List { entries, more } => {
            let es: Vec<String> = entries
                .iter()
                .map(|e| {
                    format!(
                        "{{\"path\":{},\"type\":{},\"size\":{}}}",
                        quote(&hex_of(&e.path)),
                        name_of(&FILES_ENTRY_TYPE_NAMES, e.kind),
                        e.size
                    )
                })
                .collect();
            format!(",\"entries\":[{}],\"more\":{more}", es.join(","))
        }
        FilesAnswer::ReadMany { items, more } => {
            let is: Vec<String> = items
                .iter()
                .map(|i| {
                    format!(
                        "{{\"error\":{},\"errno\":{},\"content\":{},\"size_at_open\":{}}}",
                        name_of(&FILES_ERROR_NAMES, i.error),
                        quote(&i.errno),
                        quote(&hex_of(&i.content)),
                        i.size_at_open
                    )
                })
                .collect();
            format!(",\"items\":[{}],\"more\":{more}", is.join(","))
        }
        FilesAnswer::None | FilesAnswer::MakeDir | FilesAnswer::Remove | FilesAnswer::Rename => String::new(),
    };
    format!("{{\"answer\":{{{head}{tail}}}}}")
}

/// What a refused file call says: whether it may have run (an unmarked error, an answer or a
/// record that does not check), or the reason it was not dispatched; `check` is the kind of
/// rule that refused it, stated only where the case's call says `rule`.
fn refused_json(e: &Error, with_rule: bool) -> String {
    let (outcome, check) = match e {
        Error::Call(c) => {
            (c.not_dispatched.as_ref().map_or("may_have_run".to_owned(), |r| format!("not_dispatched:{r}")), "")
        }
        Error::Record(r) => ("may_have_run".to_owned(), r.check.name()),
        Error::Malformed(_) => ("may_have_run".to_owned(), "malformed"),
        Error::Transport(_) | Error::Unanswered { .. } => ("may_have_run".to_owned(), ""),
        // Nothing was sent: the session stopped, is recovering, or the call was refused here.
        Error::Stopped(_) | Error::Recovering | Error::Usage(_) => ("not_dispatched:request".to_owned(), ""),
        other => panic!("a file call ended in {other}, which no case expects"),
    };
    if with_rule {
        format!("{{\"refused\":{},\"check\":{}}}", quote(&outcome), quote(check))
    } else {
        format!("{{\"refused\":{}}}", quote(&outcome))
    }
}

/// The same JSON whatever the order of an object's members.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| b.get(k).is_some_and(|w| same(v, w)))
        }
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(v, w)| same(v, w)),
        _ => a == b,
    }
}

#[test]
fn the_file_calls_against_the_files_daemon() {
    let f = load("internal/clientcases/testdata/files-calls.json");
    let cases = list(&f, "cases");
    assert!(!cases.is_empty(), "no file-call cases");
    let Ok(url) = std::env::var("PLIMSOLL_FILES_URL") else {
        assert!(
            std::env::var("PLIMSOLL_CASE_VERDICTS").is_err(),
            "PLIMSOLL_FILES_URL names no files daemon, and the verdicts would miss the file-call cases"
        );
        eprintln!("PLIMSOLL_FILES_URL is not set: no files daemon, nothing checked (go test ./clients/rust serves it)");
        return;
    };
    for c in cases {
        let client = Client::new(&url).unwrap();
        let mut s = client.open_session(&OpenOptions::default()).expect("a session on the files daemon");
        assert_eq!(s.file_scopes(), [1], "the files daemon takes the work scope alone");
        assert_eq!(s.work_dir(), "/work");
        let mut calls = Vec::new();
        for call in list(c.get("input").unwrap(), "calls") {
            let trace =
                call.get("forge").and_then(Value::as_str).map(|n| format!("forge-files-{n}")).unwrap_or_default();
            let op = operation(call.get("call").unwrap());
            calls.push(match s.run_files_traced(FilesScope::Work, op, &trace) {
                Ok(done) => {
                    assert_eq!(done.record().sequence, s.chain().0, "a record in the chain");
                    answer_json(done.result())
                }
                Err(e) => refused_json(&e, flag_of(call, "rule")),
            });
        }
        let got = format!("{{\"calls\":[{}]}}", calls.join(","));
        let want = c.get("expect").and_then(|e| e.get("files-call")).unwrap();
        let parsed = plimsoll_client::json::parse(&got).unwrap();
        assert!(same(&parsed, want), "{}: got {got}", text(c, "id"));
        verdict(text(c, "id"), "files-call", &got);
        let _ = s.close();
    }
}

// Finding hunt-quality-827: the close of a session refused at its open is given a budget of its
// own, 10 seconds, and not the client's timeout, since the caller waits for the refusal. The
// liar daemon (PLIMSOLL_LIAR_URL) opens a session whose fingerprint is not its ID and never
// answers its close.
#[test]
fn a_rejected_opens_close_waits_its_budget_not_the_timeout() {
    let Ok(url) = std::env::var("PLIMSOLL_LIAR_URL") else {
        assert!(std::env::var_os("PLIMSOLL_CASE_VERDICTS").is_none(), "PLIMSOLL_LIAR_URL names no liar daemon");
        eprintln!("PLIMSOLL_LIAR_URL is not set: nothing checked (go test ./clients/rust serves the daemon)");
        return;
    };
    let timeout = std::time::Duration::from_secs(30);
    let opts = OpenOptions { trace_id: "bad-fingerprint-stalled-close".into(), ..OpenOptions::default() };
    let started = std::time::Instant::now();
    let err =
        Client::new(&url).unwrap().with_timeout(timeout).open_session(&opts).expect_err("another session's print");
    let waited = if started.elapsed() < timeout / 2 { "budget" } else { "request-timeout" };
    let says = format!("{{\"code\":{},\"waited\":{}}}", quote(err.code()), quote(waited));
    verdict("session/rejected-open-stalled-close", "rejected-close", &says);
    assert_eq!(says, "{\"code\":\"data_loss\",\"waited\":\"budget\"}", "{err}");
}
