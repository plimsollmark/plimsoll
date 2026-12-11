// A refusal marked not dispatched, reason capacity, that states a wait (a daemon's rate
// states the time until the caller's next token, as a google.rpc.RetryInfo detail) is
// waited out and sent again; nothing else is (queue item 26: both stopped runs of the D1
// review died on such a refusal). A scripted daemon on 127.0.0.1 answers each request with
// the next answer of its script, the shared answers of protocol/testdata/answers.json among
// them, and records each request's ID.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{list, load, text};
use plimsoll_client::client::{Client, Error};

/// One answer: its status, its body, whether it echoes the request's ID, and the
/// not-dispatched mark its header carries, if any.
#[derive(Clone)]
struct Answer {
    status: u16,
    body: String,
    echo: bool,
    mark: String,
}

fn shared(name: &str) -> Answer {
    let f = load("protocol/testdata/answers.json");
    let a =
        list(&f, "answers").iter().find(|a| text(a, "name") == name).unwrap_or_else(|| panic!("no answer {name:?}"));
    let status = match a.get("status") {
        Some(plimsoll_client::json::Value::Number(n)) => n.parse().unwrap(),
        _ => panic!("no status"),
    };
    let mark = a.get("mark").and_then(plimsoll_client::json::Value::as_str).unwrap_or("").to_owned();
    Answer { status, body: text(a, "body").to_owned(), echo: text(a, "echo") == "match", mark }
}

fn describe_ok() -> Answer {
    Answer {
        status: 200,
        body: r#"{"sandbox":"wasm","isolation":"process","protocol":9}"#.into(),
        echo: true,
        mark: String::new(),
    }
}

/// Serves the script, one answer per connection, the last one again once it runs out, and
/// returns the daemon's URL and the request IDs it was sent.
fn serve(script: Vec<Answer>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let ids = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&ids);
    thread::spawn(move || {
        for (i, conn) in listener.incoming().enumerate() {
            let Ok(mut s) = conn else { return };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut id, mut length) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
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
            let _ = r.read_exact(&mut body);
            seen.lock().unwrap().push(id.clone());
            let a = &script[i.min(script.len() - 1)];
            let mut echo = if a.echo { format!("Plimsoll-Request-Id: {id}\r\n") } else { String::new() };
            if !a.mark.is_empty() {
                echo.push_str("Plimsoll-Not-Dispatched: ");
                echo.push_str(&a.mark);
                echo.push_str("\r\n");
            }
            let out = format!(
                "HTTP/1.1 {} X\r\nContent-Type: application/json\r\n{echo}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                a.status,
                a.body.len(),
                a.body
            );
            let _ = s.write_all(out.as_bytes());
        }
    });
    (url, ids)
}

const WAIT: &str = "a rate refusal whose wait has a field a newer daemon added"; // 1.5 s

#[test]
fn a_rate_refusal_is_waited_out_and_sent_again() {
    let (url, ids) = serve(vec![shared(WAIT), describe_ok()]);
    let start = Instant::now();
    Client::new(&url).unwrap().describe().expect("the call after the stated wait");
    assert!(start.elapsed() >= Duration::from_millis(1500), "sent again after {:?}", start.elapsed());
    assert!(start.elapsed() <= Duration::from_millis(1800 + 1000), "waited {:?}", start.elapsed());
    let ids = ids.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1], "the request ID was sent twice");
}

#[test]
fn only_a_bound_marked_capacity_refusal_with_a_wait_is_sent_again() {
    for (name, sent) in [
        ("a rate refusal's wait, but the echo is missing", 1),
        ("a wait with no mark, which may have run", 1),
        ("a wait beside a mark for the request", 1),
        ("a rate refusal whose wait does not decode", 1),
        ("a rate refusal whose wait is negative", 1),
        ("at capacity: a call already waiting for its session's turn", 1),
    ] {
        let (url, ids) = serve(vec![shared(name)]);
        let err = Client::new(&url).unwrap().describe().expect_err(name);
        assert!(matches!(err, Error::Call(_)), "{name}: {err}");
        assert_eq!(ids.lock().unwrap().len(), sent, "{name}");
    }
}

#[test]
fn the_budget_the_timeout_and_the_retries_bound_the_waits() {
    // Retries off: one send, and the wait readable on the refusal.
    let (url, ids) = serve(vec![shared(WAIT)]);
    let err = Client::new(&url).unwrap().with_rate_limit_retries(0, Duration::ZERO).describe().expect_err("refused");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert_eq!(e.retry_after(), Some(Duration::from_millis(1500)));
    assert!(err.nothing_ran());
    assert_eq!(ids.lock().unwrap().len(), 1);
    // A wait of 1.5 s or more past a budget of 1 s is not begun.
    let (url, ids) = serve(vec![shared(WAIT)]);
    let start = Instant::now();
    Client::new(&url).unwrap().with_rate_limit_retries(5, Duration::from_secs(1)).describe().expect_err("refused");
    assert!(start.elapsed() < Duration::from_millis(1000), "waited {:?}", start.elapsed());
    assert_eq!(ids.lock().unwrap().len(), 1);
    // Nor one as long as the call's timeout.
    let (url, ids) = serve(vec![shared(WAIT)]);
    Client::new(&url).unwrap().with_timeout(Duration::from_secs(1)).describe().expect_err("refused");
    assert_eq!(ids.lock().unwrap().len(), 1);
    // A minute, past the default 30 s.
    let (url, ids) = serve(vec![shared("at capacity: the caller's runs per minute")]);
    let err = Client::new(&url).unwrap().describe().expect_err("refused");
    let Error::Call(e) = &err else { panic!("{err}") };
    assert_eq!(e.retry_after(), Some(Duration::from_secs(60)));
    assert_eq!(ids.lock().unwrap().len(), 1);
}
