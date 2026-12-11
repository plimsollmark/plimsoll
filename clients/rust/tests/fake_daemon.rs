// The client's HTTP path against a scripted daemon on 127.0.0.1: one honest answer
// (framed by length and by chunks), then answers that lie or break in one way each. The
// scripted daemon stamps its honest record with this crate's own digest code, so this
// tests the transport and the binding, not the digests (tests/vectors.rs tests those
// against the files every client reads).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use plimsoll_client::client::{Client, Error};
use plimsoll_client::json;
use plimsoll_client::record::{Check, record_digest, request_digest, result_digest};
use plimsoll_client::wire::{Payload, Record, Request, Response, quote};

/// What the scripted daemon does with one call.
enum Script {
    /// The honest answer, framed by Content-Length.
    Honest,
    /// The honest answer, framed by chunks.
    Chunked,
    /// The honest answer with no echo of the request ID.
    NoEcho,
    /// The honest answer with the request ID echoed twice.
    TwoEchoes,
    /// The honest answer whose stdout changed after the record was stamped.
    ChangedAfterStamp,
    /// The honest answer cut off before its stated length.
    CutShort,
    /// The honest answer with neither a length nor chunks, ended by closing.
    CloseDelimited,
    /// A refusal at capacity, marked not dispatched, echoed or not.
    AtCapacity { echo: bool },
    /// An answer written by hand: given the echo header's line and the honest body.
    Raw(fn(&str, &str) -> String),
    /// The honest answer, its head sent one byte every `gap`, so no single read waits long.
    Trickle(Duration),
    /// Nothing at all for `wait`, then the honest answer: one read that would wait long.
    Stall(Duration),
}

/// Reads one HTTP request: the request ID header and the JSON body.
fn read_call(stream: &mut std::net::TcpStream) -> (String, Request) {
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let (mut id, mut length) = (String::new(), 0usize);
    loop {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("Plimsoll-Request-Id") {
                v.trim().clone_into(&mut id);
            } else if k.eq_ignore_ascii_case("Content-Length") {
                length = v.trim().parse().unwrap();
            }
        }
    }
    let mut body = vec![0u8; length];
    r.read_exact(&mut body).unwrap();
    (id, Request::from_json(&json::parse_bytes(&body).unwrap(), false).unwrap())
}

/// The honest answer's JSON for `req`: a snippet that printed "2\n", with its record.
fn honest(req: &Request, stdout_b64: &str) -> String {
    let resp_json = |record: &str| {
        format!(
            r#"{{"sandbox":"wasm","isolation":"process","daemonVersion":"v0.28.0","durationMs":"3","javascript":{{"stdout":{}}}{record}}}"#,
            quote(stdout_b64)
        )
    };
    let resp = Response::from_json(&json::parse(&resp_json("")).unwrap()).unwrap();
    let mut r = Record {
        version: plimsoll_client::tables::RECORD_VERSION,
        request_sha256: request_digest(req),
        result_sha256: result_digest(&resp, plimsoll_client::tables::RECORD_VERSION),
        provider: "wasm".into(),
        isolation: "process".into(),
        daemon_version: "v0.28.0".into(),
        started_unix_ms: 1_790_000_000_000,
        ended_unix_ms: 1_790_000_000_003,
        ..Record::default()
    };
    r.sha256 = record_digest(&r);
    resp_json(&format!(
        r#","record":{{"version":6,"requestSha256":"{}","resultSha256":"{}","provider":"wasm","isolation":"process","daemonVersion":"v0.28.0","startedUnixMs":"1790000000000","endedUnixMs":"1790000000003","recordSha256":"{}"}}"#,
        r.request_sha256, r.result_sha256, r.sha256
    ))
}

fn serve(script: Script) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let (id, req) = read_call(&mut s);
        let echo = format!("Plimsoll-Request-Id: {id}\r\n");
        let ok = |body: &str, echo: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{echo}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let out = match script {
            Script::Honest => ok(&honest(&req, "Mgo="), &echo),
            Script::NoEcho => ok(&honest(&req, "Mgo="), ""),
            Script::TwoEchoes => ok(&honest(&req, "Mgo="), &format!("{echo}{echo}")),
            // The record was stamped over "2\n"; the answer says "3\n".
            Script::ChangedAfterStamp => ok(&honest(&req, "Mgo=").replace("\"Mgo=\"", "\"Mwo=\""), &echo),
            Script::Chunked => {
                let body = honest(&req, "Mgo=");
                let (a, b) = body.split_at(body.len() / 2);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{echo}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x};ext=1\r\n{b}\r\n0\r\n\r\n",
                    a.len(),
                    b.len()
                )
            }
            Script::CutShort => {
                let body = honest(&req, "Mgo=");
                format!("HTTP/1.1 200 OK\r\n{echo}Content-Length: {}\r\n\r\n{}", body.len() + 10, body)
            }
            Script::CloseDelimited => format!("HTTP/1.1 200 OK\r\n{echo}\r\n{}", honest(&req, "Mgo=")),
            Script::Raw(f) => f(&echo, &honest(&req, "Mgo=")),
            Script::Trickle(gap) => {
                let body = honest(&req, "Mgo=");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nX-Pad: {}\r\n{echo}Content-Length: {}\r\n\r\n",
                    "a".repeat(40),
                    body.len()
                );
                for b in head.bytes() {
                    thread::sleep(gap);
                    if s.write_all(&[b]).is_err() {
                        return;
                    }
                }
                let _ = s.write_all(body.as_bytes());
                return;
            }
            Script::Stall(wait) => {
                thread::sleep(wait);
                ok_head(&echo, &honest(&req, "Mgo="))
            }
            Script::AtCapacity { echo: with } => {
                let body = r#"{"code":"resource_exhausted","message":"at capacity","details":[{"type":"plimsoll.v1.NotDispatched","value":"CAY"}]}"#;
                format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\n\r\n{body}",
                    if with { echo.as_str() } else { "" },
                    body.len()
                )
            }
        };
        let _ = s.write_all(out.as_bytes());
    });
    url
}

fn call(script: Script) -> Result<plimsoll_client::client::Checked, Error> {
    let req = Request {
        payload: Payload::JavaScript { code: "console.log(1+1)".into(), grant_profile: String::new() },
        ..Request::default()
    };
    Client::new(&serve(script)).unwrap().run(&req)
}

#[test]
fn an_honest_answer_is_accepted_framed_by_length_or_by_chunks() {
    for script in [Script::Honest, Script::Chunked] {
        let got = call(script).expect("the honest answer");
        assert_eq!(got.record().provider, "wasm");
    }
}

#[test]
fn an_answer_not_bound_to_the_request_is_not_believed() {
    for script in [Script::NoEcho, Script::TwoEchoes] {
        let err = call(script).expect_err("an unbound success");
        let Error::Call(e) = &err else { panic!("{err}") };
        assert!(e.answer_not_bound && e.code == "data_loss", "{e}");
        assert!(!err.nothing_ran());
    }
    let err = call(Script::AtCapacity { echo: false }).expect_err("refused");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert!(e.answer_not_bound && e.not_dispatched.is_none(), "an unbound refusal kept its mark: {e}");
    assert!(!err.nothing_ran());
}

#[test]
fn a_bound_refusal_keeps_its_mark() {
    let err = call(Script::AtCapacity { echo: true }).expect_err("refused");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert_eq!(e.not_dispatched.as_deref(), Some("capacity"));
    assert!(err.nothing_ran());
}

#[test]
fn a_result_changed_after_its_record_was_stamped_is_refused() {
    let err = call(Script::ChangedAfterStamp).expect_err("a changed result");
    let Error::Record(r) = &err else { panic!("{err}") };
    assert_eq!(r.check, Check::Mismatch);
    assert!(r.why.contains("result digest"), "{}", r.why);
    assert!(!err.nothing_ran());
}

#[test]
fn an_answer_cut_off_or_not_framed_is_not_read() {
    // Cut short of its stated length: the connection failed on the way (unavailable, as Go's
    // client reads it; internal/clientsuite/testdata/cut-answers.json).
    let err = call(Script::CutShort).expect_err("a cut answer");
    assert!(matches!(err, Error::Transport(_)), "{err}");
    assert_eq!(err.code(), "unavailable");
    assert!(!err.nothing_ran());
    // Framed by neither a length nor chunks: unreadable.
    let err = call(Script::CloseDelimited).expect_err("an unframed answer");
    assert!(matches!(err, Error::Malformed(_)), "{err}");
    assert_eq!(err.code(), "data_loss");
    assert!(!err.nothing_ran());
}

fn malformed(script: Script, what: &str) {
    let err = call(script).expect_err(what);
    assert!(matches!(err, Error::Malformed(_)), "{what}: {err}");
    assert!(!err.nothing_ran(), "{what}");
}

fn ok_head(echo: &str, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{echo}Content-Length: {}\r\n\r\n{body}", body.len())
}

// The framing rules, each by an answer that breaks only it (review finding 3, the three
// HTTP checks no test held; finding 7, the folded line, the informational answer and the
// transfer coding).
#[test]
fn an_answer_framed_wrongly_is_not_read() {
    malformed(Script::Raw(|e, b| ok_head(e, b).replacen("HTTP/1.1", "HTTP/2.0", 1)), "an HTTP/2 status line");
    malformed(Script::Raw(|e, b| ok_head(e, b).replacen("200", "2000", 1)), "a status of four digits");
    malformed(Script::Raw(|e, b| ok_head(e, b).replacen("200", "+20", 1)), "a status with a sign");
    // The chunk's data is followed by text, not its line end; what follows would end the
    // answer cleanly.
    malformed(
        Script::Raw(|e, b| {
            format!("HTTP/1.1 200 OK\r\n{e}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{b}XX\r\n0\r\n\r\n", b.len())
        }),
        "a chunk without its line end",
    );
    malformed(
        Script::Raw(|e, b| {
            format!("HTTP/1.1 200 OK\r\n{e}Content-Length: {0}\r\nContent-Length: {0}\r\n\r\n{b}", b.len())
        }),
        "two Content-Length headers",
    );
    malformed(
        Script::Raw(|e, b| format!("HTTP/1.1 200 OK\r\n{e}Content-Length: +{}\r\n\r\n{b}", b.len())),
        "a length with a sign",
    );
    malformed(
        Script::Raw(|e, b| {
            format!("HTTP/1.1 200 OK\r\n{e}Transfer-Encoding: chunked\r\n\r\n+{:x}\r\n{b}\r\n0\r\n\r\n", b.len())
        }),
        "a chunk size with a sign",
    );
    malformed(
        Script::Raw(|e, b| {
            format!("HTTP/1.1 200 OK\r\n{e}Transfer-Encoding: gzip, chunked\r\n\r\n{:x}\r\n{b}\r\n0\r\n\r\n", b.len())
        }),
        "a transfer coding beside chunks",
    );
    malformed(
        Script::Raw(|e, b| {
            format!("HTTP/1.1 200 OK\r\n{e}Transfer-Encoding: identity\r\nContent-Length: {}\r\n\r\n{b}", b.len())
        }),
        "an unknown transfer coding beside a length",
    );
    malformed(
        Script::Raw(|e, b| {
            format!(
                "HTTP/1.1 200 OK\r\n{e}Transfer-Encoding: chunked\r\nContent-Length: {0}\r\n\r\n{0:x}\r\n{b}\r\n0\r\n\r\n",
                b.len()
            )
        }),
        "chunks and a length at once",
    );
    // A folded line would make " Plimsoll-Request-Id: ..." an echo of its own here, where Go
    // joins it to the header before.
    let err = call(Script::Raw(|e, b| ok_head(&format!("X-A: 1\r\n {e}"), b))).expect_err("a folded line");
    assert!(matches!(err, Error::Malformed(_)) && err.to_string().contains("a folded header line"), "{err}");
    malformed(
        Script::Raw(|e, b| ok_head(&e.replacen("Plimsoll-Request-Id:", "Plimsoll-Request-Id :", 1), b)),
        "a space before a header's colon",
    );
    malformed(
        Script::Raw(|e, b| format!("HTTP/1.1 101 Switching Protocols\r\n\r\n{}", ok_head(e, b))),
        "a protocol switch",
    );
    malformed(
        Script::Raw(|e, b| "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(6) + &ok_head(e, b)),
        "six informational answers",
    );
    // Go ignores Transfer-Encoding on an HTTP/1.0 answer and would read the chunks' framing
    // as body (finding rust-client-11): refused here rather than read another way.
    malformed(
        Script::Raw(|e, b| {
            format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n{e}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
                b.len()
            )
        }),
        "an HTTP/1.0 answer framed by chunks",
    );
}

#[test]
fn an_informational_answer_is_skipped_as_go_skips_it() {
    // Five informational answers, then the answer: read, as Go reads it.
    let got = call(Script::Raw(|e, b| {
        "HTTP/1.1 100 Continue\r\n\r\n".repeat(4) + "HTTP/1.1 103 Early Hints\r\n\r\n" + &ok_head(e, b)
    }));
    assert_eq!(got.expect("after five informational answers").record().provider, "wasm");
    // An informational answer's headers are not the answer's: its mark is not believed.
    let err = call(Script::Raw(|e, _| {
        format!(
            "HTTP/1.1 103 Early Hints\r\n{e}Plimsoll-Not-Dispatched: capacity\r\nContent-Length: 0\r\n\r\nHTTP/1.1 500 Internal Server Error\r\n{e}Content-Length: 18\r\n\r\n{{\"code\":\"internal\"}}"
        )
    }))
    .expect_err("an internal error");
    let Error::Call(c) = &err else { panic!("{err}") };
    assert!(c.not_dispatched.is_none(), "the informational answer's mark was believed: {c}");
}

#[test]
fn a_mark_is_trimmed_as_http_trims_it_and_no_further() {
    let marked = |value: &'static str| -> Option<String> {
        let f: fn(&str, &str) -> String = match value {
            "tab" => {
                |e, _| format!("HTTP/1.1 429 X\r\n{e}Plimsoll-Not-Dispatched: \tcapacity \r\nContent-Length: 0\r\n\r\n")
            }
            _ => |e, _| {
                format!("HTTP/1.1 429 X\r\n{e}Plimsoll-Not-Dispatched: \u{a0}capacity\r\nContent-Length: 0\r\n\r\n")
            },
        };
        match call(Script::Raw(f)) {
            Err(Error::Call(c)) => c.not_dispatched,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(marked("tab").as_deref(), Some("capacity"));
    // A no-break space is not HTTP whitespace: Go keeps it, so the value names no reason.
    assert_eq!(marked("nbsp"), None);
}

#[test]
fn the_timeout_is_a_deadline_for_the_whole_call() {
    let req = Request {
        payload: Payload::JavaScript { code: "console.log(1+1)".into(), grant_profile: String::new() },
        ..Request::default()
    };
    // One byte every 0.25 s keeps every read under the timeout (the head alone takes 30 s);
    // a daemon that says nothing for 20 s holds one read that long.
    for script in [Script::Trickle(Duration::from_millis(250)), Script::Stall(Duration::from_secs(20))] {
        let client = Client::new(&serve(script)).unwrap().with_timeout(Duration::from_secs(1));
        let started = Instant::now();
        let err = client.run(&req).expect_err("a daemon slower than the deadline");
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1800), "the call took {took:?} with a 1 s timeout");
        assert!(matches!(err, Error::Transport(_)), "{err}");
        assert!(!err.nothing_ran());
    }
}

#[test]
fn a_token_or_host_that_would_break_the_request_head_is_refused_before_sending() {
    for bad in ["tok\r\nPlimsoll-Request-Id: injected", "tok\n", "to k", "tok\t", "\u{7f}", ""] {
        let err = Client::new("http://127.0.0.1:1").unwrap().with_token(bad).expect_err(bad);
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{bad:?}: {err}");
    }
    assert!(Client::new("http://127.0.0.1:1").unwrap().with_token("abc.DEF-123_~+/=").is_ok());
    for bad in ["http://a\r\nb:1", "http://a b:1", "http://a\tb:1"] {
        assert!(matches!(Client::new(bad), Err(Error::Usage(_))), "{bad:?}");
    }
}

#[test]
fn a_run_without_a_payload_this_client_sends_is_refused_before_connecting() {
    // Nothing listens on port 1: a refusal made after connecting would read NotSent.
    let c = Client::new("http://127.0.0.1:1").unwrap();
    for (what, payload) in [
        ("a module run", Payload::Module { model: "m".into(), end_time: 1.0, step: 0.1, rows: vec![vec![1.0]] }),
        ("no payload", Payload::None),
    ] {
        let err = c.run(&Request { payload, ..Request::default() }).expect_err(what);
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{what}: {err}");
    }
}

#[test]
fn an_unbound_success_says_once_that_the_call_may_have_run() {
    let err = call(Script::NoEcho).expect_err("unbound");
    let s = err.to_string();
    assert_eq!(s.matches("may have run").count(), 1, "{s}");
}

// Built without the tls feature (the default), an https:// address is refused before
// anything is sent; built with it, it is taken (tests/tls.rs tests the connections).
#[test]
fn an_https_address_is_taken_only_with_the_tls_feature() {
    let got = Client::new("https://127.0.0.1:8746");
    if cfg!(feature = "tls") {
        assert!(got.expect("https:// with the tls feature").https());
    } else {
        let err = got.expect_err("https:// without the tls feature");
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{err}");
        assert!(err.to_string().contains("without its tls feature"), "{err}");
    }
    for bad in ["ftp://127.0.0.1:1", "127.0.0.1:1", "https:/127.0.0.1:1"] {
        assert!(matches!(Client::new(bad), Err(Error::Usage(_))), "{bad}");
    }
    // The scheme in any case, as Go reads it.
    assert_eq!(Client::new("HTTPS://127.0.0.1:1").is_ok(), cfg!(feature = "tls"));
}
