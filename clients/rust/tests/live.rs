// Calls to a real daemon, run when PLIMSOLL_RUST_LIVE_URL names one (live.sh starts
// plimsolld with the wasm provider on this machine and sets it; nothing here is billed).
// Without it each test says so and passes, so `cargo test` alone needs no daemon.

use plimsoll_client::client::{Client, Error};
use plimsoll_client::wire::{Payload, Request, RunResult};

fn daemon() -> Option<Client> {
    match std::env::var("PLIMSOLL_RUST_LIVE_URL") {
        Ok(url) if !url.is_empty() => {
            let token = std::env::var("PLIMSOLL_RUST_LIVE_TOKEN").unwrap_or_default();
            let c = Client::new(&url).unwrap().with_token(&token).unwrap();
            Some(with_live_root(c))
        }
        _ => {
            eprintln!("PLIMSOLL_RUST_LIVE_URL is not set: no daemon, nothing checked (clients/rust/live.sh sets it)");
            None
        }
    }
}

/// For an https:// daemon (live.sh's second run), the test authority its certificate is
/// from, named by `PLIMSOLL_RUST_LIVE_CA`.
#[cfg(feature = "tls")]
fn with_live_root(c: Client) -> Client {
    match std::env::var("PLIMSOLL_RUST_LIVE_CA") {
        Ok(ca) if !ca.is_empty() => {
            let c = c.with_root_certificate_file(&ca).unwrap();
            eprintln!("live: over https://, trusting the test authority in {ca}");
            c
        }
        _ => c,
    }
}

#[cfg(not(feature = "tls"))]
fn with_live_root(c: Client) -> Client {
    c
}

fn snippet(code: &str) -> Request {
    Request {
        timeout_ms: 10_000,
        payload: Payload::JavaScript { code: code.into(), grant_profile: String::new() },
        ..Request::default()
    }
}

#[test]
fn a_snippet_runs_and_its_record_checks() {
    let Some(c) = daemon() else { return };
    let got = c.run(&Request { trace_id: "rust-live-1".into(), ..snippet("console.log(1+1)") }).expect("the run");
    let RunResult::JavaScript(out) = &got.response().result else {
        panic!("not a snippet's result: {:?}", got.response().result)
    };
    assert_eq!(out.stdout, b"2\n");
    assert_eq!(out.exit_code, 0);
    assert_eq!(got.response().sandbox, "wasm");
    assert_eq!(got.record().isolation, "process");
    assert_eq!(got.record().version, plimsoll_client::tables::RECORD_VERSION);
    eprintln!(
        "live: ran at {} on {}, daemon {:?}, record {}",
        got.record().isolation,
        got.record().provider,
        got.record().daemon_version,
        got.record().sha256
    );
}

#[test]
fn a_failing_snippet_is_a_result_not_an_error() {
    let Some(c) = daemon() else { return };
    let got = c.run(&snippet("console.error('no'); process.exit(3)")).expect("a non-zero exit is a normal result");
    let RunResult::JavaScript(out) = &got.response().result else { panic!("not a snippet's result") };
    assert_ne!(out.exit_code, 0);
}

#[test]
fn a_floor_the_daemon_cannot_meet_is_refused_before_anything_runs() {
    let Some(c) = daemon() else { return };
    let err = c
        .run(&Request { minimum_isolation: "kernel".into(), ..snippet("console.log(1)") })
        .expect_err("wasm is process tier");
    let Error::Call(e) = &err else { panic!("not the daemon's refusal: {err}") };
    assert_eq!(e.not_dispatched.as_deref(), Some("isolation"), "{e}");
    assert!(err.nothing_ran());
}

#[test]
fn a_cell_through_run_is_refused_with_its_mark() {
    let Some(c) = daemon() else { return };
    let req = Request {
        payload: Payload::Cell { language: "python".into(), code: "1".into(), files: vec![] },
        ..Request::default()
    };
    let err = c.run(&req).expect_err("Run refuses a cell");
    assert!(err.nothing_ran(), "{err}");
}

#[test]
fn a_call_without_the_token_is_refused_before_anything_runs() {
    if daemon().is_none() {
        return;
    }
    let c = with_live_root(Client::new(&std::env::var("PLIMSOLL_RUST_LIVE_URL").unwrap()).unwrap());
    let err = c.run(&snippet("console.log(1)")).expect_err("no credential");
    let Error::Call(e) = &err else { panic!("not the daemon's refusal: {err}") };
    assert_eq!(e.code, "unauthenticated", "{e}");
    assert_eq!(e.not_dispatched.as_deref(), Some("permission"), "{e}");
}

#[test]
fn refusals_made_here_send_nothing() {
    // No daemon needed: these never open a connection.
    let c = Client::new("http://127.0.0.1:9").unwrap();
    let err = c.run(&Request { trace_id: "has a space".into(), ..snippet("1") }).unwrap_err();
    assert!(matches!(err, Error::Usage(_)) && err.nothing_ran());
    // An https:// address is refused unless the crate was built with its tls feature.
    assert_eq!(Client::new("https://example.invalid:443").is_ok(), cfg!(feature = "tls"));
    // Without a port, http:// takes 80, as Go's and Python's clients do.
    assert_eq!(Client::new("http://127.0.0.1").unwrap().port(), 80);
    // Port 9 (discard) is closed here: the connection is refused, so nothing was sent.
    let err = c.run(&snippet("1")).unwrap_err();
    assert!(matches!(err, Error::NotSent(_)), "{err}");
    assert!(err.nothing_ran());
}

#[test]
fn describe_states_the_wasm_provider_and_no_sessions() {
    let Some(c) = daemon() else { return };
    let d = c.describe().expect("describe");
    assert_eq!(
        (d.protocol, d.sandbox.as_str(), d.isolation.as_str()),
        (plimsoll_client::tables::PROTOCOL, "wasm", "process")
    );
    assert!(!d.supports_sessions);
}

#[test]
fn a_daemon_without_sessions_refuses_an_open_before_anything_runs() {
    let Some(c) = daemon() else { return };
    let err = c.open_session(&plimsoll_client::session::OpenOptions::default()).expect_err("wasm keeps no sessions");
    let Error::Call(e) = &err else { panic!("not the daemon's refusal: {err}") };
    assert_eq!(e.code, "unimplemented", "{e}");
    assert!(err.nothing_ran(), "{e}");
}
