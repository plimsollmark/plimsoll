// Sessions on a real daemon, run when PLIMSOLL_RUST_LIVE_SESSIONS_URL names one
// (live-sessions.sh starts plimsolld with the docker provider and sessions on, on this
// machine; nothing is billed). Without it each test says so and passes, so `cargo test`
// alone needs no daemon and no docker. The wasm provider keeps no sessions, which
// tests/live.rs checks.

// Test code: short names for the client, the session and its answers read better here.
#![allow(clippy::many_single_char_names)]

use plimsoll_client::client::{Client, Error};
use plimsoll_client::session::{AttachOptions, Checkpoint, OpenOptions};
use plimsoll_client::wire::{File, RunResult};

fn daemon() -> Option<Client> {
    match std::env::var("PLIMSOLL_RUST_LIVE_SESSIONS_URL") {
        Ok(url) if !url.is_empty() => {
            let token = std::env::var("PLIMSOLL_RUST_LIVE_SESSIONS_TOKEN").unwrap_or_default();
            Some(Client::new(&url).unwrap().with_token(&token).unwrap().with_daemon_name("rust-live").unwrap())
        }
        _ => {
            eprintln!(
                "PLIMSOLL_RUST_LIVE_SESSIONS_URL is not set: no daemon, nothing checked (clients/rust/live-sessions.sh sets it)"
            );
            None
        }
    }
}

fn stdout(r: &RunResult) -> String {
    match r {
        RunResult::JavaScript(o) | RunResult::Cell(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        RunResult::Project(p) => p.steps.iter().map(|s| String::from_utf8_lossy(&s.stdout).into_owned()).collect(),
        _ => panic!("no output: {r:?}"),
    }
}

#[test]
fn a_session_keeps_files_and_cells_and_its_chain_checks_to_the_close() {
    let Some(c) = daemon() else { return };
    let d = c.describe().expect("describe");
    assert!(d.supports_sessions, "the daemon keeps no sessions: {d:?}");
    let mut s = c
        .open_session(&OpenOptions {
            minimum_isolation: "container".into(),
            languages: vec!["python".into()],
            ..OpenOptions::default()
        })
        .expect("open");
    assert_eq!(s.generation(), 1);
    let a = s.run_javascript("require('fs').writeFileSync('kept.txt', 'from call 1')").expect("call 1");
    let b = s.run_javascript("console.log(require('fs').readFileSync('kept.txt', 'utf8'))").expect("call 2");
    assert_eq!(stdout(&b.response().result).trim(), "from call 1", "a file did not persist between calls");
    assert_eq!((a.record().sequence, b.record().sequence), (1, 2));
    assert_eq!(b.record().previous_sha256, a.record().sha256);
    s.run_cell("python", "x = 41").expect("cell 1");
    let cell = s.run_cell("python", "x + 1").expect("cell 2");
    assert_eq!(stdout(&cell.response().result).trim(), "42", "the interpreter forgot x");
    let p = s
        .run_project(
            vec![File { path: "hello.sh".into(), content: "echo project ran".into() }],
            vec!["sh hello.sh".into()],
        )
        .expect("project");
    assert_eq!(stdout(&p.response().result).trim(), "project ran");
    let failing = s.run_javascript("process.exit(3)").expect("a non-zero exit is a result");
    let RunResult::JavaScript(out) = &failing.response().result else { panic!("not a snippet") };
    assert_eq!(out.exit_code, 3);
    let sum = s.close().expect("close");
    assert_eq!((sum.calls, sum.ended.as_str()), (6, "closed"));
    eprintln!(
        "live session: {} calls at {} on {}, chain ending {}",
        sum.calls,
        s.isolation(),
        s.provider(),
        sum.last_record_sha256
    );
}

#[test]
fn another_worker_takes_the_session_over_from_a_checkpoint() {
    let Some(c) = daemon() else { return };
    let mut s =
        c.open_session(&OpenOptions { minimum_isolation: "container".into(), ..OpenOptions::default() }).expect("open");
    s.run_javascript("require('fs').writeFileSync('a', '1')").expect("call 1");
    // The checkpoint goes through the JSON form a store would keep.
    let saved = s.checkpoint().expect("checkpoint").to_json().unwrap();
    let cp = Checkpoint::parse(&saved).unwrap();
    let other = daemon().unwrap();
    let mut t = other.attach_session(&cp, &AttachOptions::default()).expect("attach");
    assert_eq!(t.generation(), 2);
    assert_eq!(t.chain(), s.chain());
    let got = t.run_javascript("console.log(require('fs').readFileSync('a', 'utf8'))").expect("call 2");
    assert_eq!(stdout(&got.response().result).trim(), "1");
    assert_eq!(got.record().sequence, 2);
    // The first worker's generation is spent: refused before anything runs, and it stops.
    let err = s.run_javascript("console.log('stale')").expect_err("a stale worker");
    assert!(matches!(&err, Error::Call(e) if e.stale_owner()) && err.nothing_ran(), "{err}");
    assert!(matches!(s.close(), Err(Error::Stopped(_))));
    // An attach from the old checkpoint now misses the head.
    let again = other.attach_session(&cp, &AttachOptions::default()).expect_err("an old checkpoint");
    assert!(
        matches!(&again, Error::Call(e) if e.stale_owner() || e.checkpoint_mismatch()) && again.nothing_ran(),
        "{again}"
    );
    assert_eq!(t.close().expect("close").calls, 2);
}

#[test]
fn a_floor_the_session_cannot_meet_is_refused_before_anything_runs() {
    let Some(c) = daemon() else { return };
    let err = c
        .open_session(&OpenOptions { minimum_isolation: "vm".into(), ..OpenOptions::default() })
        .expect_err("runc is not a vm");
    assert!(err.nothing_ran(), "{err}");
}
