// The checks this client makes before sending, against Go's own code, input by input:
// testdata/limits.json holds requests, software rules and base URLs and what Go said of each
// (written by testdata/limits.go with sandbox.Validate*, SoftwareRule.Validate and
// client.New). The rule each test holds: refuse every one Go refuses (a request with Go's
// own words), and refuse nothing Go takes unless the refusal is on the list
// testdata/limits-refused-beyond-go.txt, where each one was chosen.
//
// And the cleartext rule end to end: a daemon on this machine's own network address (not
// loopback) receives nothing from a client that was not told cleartext is acceptable.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::time::Duration;

use common::{list, load, text};
use plimsoll_client::client::{Client, Error};
use plimsoll_client::json::Value;
use plimsoll_client::record::validate_software_rule;
use plimsoll_client::validate;
use plimsoll_client::wire::{File, Payload, Request, SoftwareRule};

fn table() -> Value {
    load("clients/rust/testdata/limits.json")
}

/// A string of the table: a literal, or `{head, repeat, times, tail}`.
fn string(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_owned();
    }
    let part = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let times: usize = match v.get("times") {
        Some(Value::Number(n)) => n.parse().unwrap(),
        _ => panic!("not a string of the table: {v:?}"),
    };
    part("head") + &part("repeat").repeat(times) + &part("tail")
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().map(string).collect()).unwrap_or_default()
}

/// `msg` with the first quoted name among `names` (the longest first) as `%q`, as the
/// table writes Go's words.
fn masked(msg: &str, names: &[String]) -> String {
    let mut names = names.to_vec();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    for n in &names {
        let q = format!("{n:?}");
        if msg.contains(&q) {
            return msg.replacen(&q, "%q", 1);
        }
    }
    msg.to_owned()
}

fn request(case: &Value) -> (Request, Vec<String>) {
    let files: Vec<File> = case
        .get("files")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|f| File { path: string(f.get("path").unwrap()), content: string(f.get("content").unwrap()) })
                .collect()
        })
        .unwrap_or_default();
    let artifacts = strings(case.get("artifacts"));
    let language = text(case, "language").to_owned();
    let mut names = vec![language.clone()];
    names.extend(files.iter().map(|f| f.path.clone()));
    names.extend(artifacts.iter().cloned());
    let code = string(case.get("code").unwrap());
    let payload = match text(case, "kind") {
        "javascript" => Payload::JavaScript { code, grant_profile: String::new() },
        "cell" => Payload::Cell { language, code, files },
        "project" => {
            Payload::Project { grant_profile: String::new(), files, steps: strings(case.get("steps")), artifacts }
        }
        k => panic!("kind {k}"),
    };
    (Request { minimum_isolation: text(case, "floor").to_owned(), payload, ..Request::default() }, names)
}

/// What this client refuses that Go takes, held to `testdata/limits-refused-beyond-go.txt`,
/// so that each such refusal is one someone chose. `PLIMSOLL_RUST_WRITE_REFUSED=1` rewrites
/// the list instead, for a change that means to move it.
fn held_to(mut got: Vec<String>) {
    got.sort();
    let path = common::root().join("clients/rust/testdata/limits-refused-beyond-go.txt");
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
        "what this client refuses beyond Go changed.\nNo longer refused here:\n{gone:#?}\nNewly refused here:\n{new:#?}"
    );
}

/// Each request and software rule, judged here as Go judged it; and each base URL refused
/// where Go refuses it and connecting where Go's transport connects.
#[test]
fn every_check_before_sending_agrees_with_go() {
    let t = table();
    let mut beyond = Vec::new();
    let mut differ = Vec::new();
    let (mut agree, mut total) = (0, 0);

    for case in list(&t, "requests") {
        let (req, names) = request(case);
        let go = text(case, "go");
        let here = validate::request(&req).err().map(|m| masked(&m, &names)).unwrap_or_default();
        let what =
            format!("request ({}): {}, floor {:?}", text(case, "kind"), text(case, "about"), text(case, "floor"));
        total += 1;
        if here == go {
            agree += 1;
        } else if go.is_empty() {
            beyond.push(format!("{what}: {here}"));
        } else {
            differ.push(format!("{what}: Go says {go:?}, this client {here:?}"));
        }
    }

    for case in list(&t, "software_rules") {
        let rule = SoftwareRule { mode: text(case, "mode").to_owned(), identities: strings(case.get("identities")) };
        let go = text(case, "go");
        let here = validate_software_rule(&rule).err().unwrap_or_default();
        total += 1;
        if here == go {
            agree += 1;
        } else if go.is_empty() {
            beyond.push(format!("software rule: {}: {here}", text(case, "about")));
        } else {
            differ.push(format!("software rule: {}: Go says {go:?}, this client {here:?}", text(case, "about")));
        }
    }

    let mut not_built = 0;
    for case in list(&t, "addresses") {
        let url = text(case, "url");
        for (opt_in, go) in [(false, text(case, "go")), (true, text(case, "go_insecure_http"))] {
            let got = if opt_in { Client::new_insecure_http(url) } else { Client::new(url) };
            let what = format!("address {url:?}{}", if opt_in { ", cleartext allowed" } else { "" });
            total += 1;
            if url.to_ascii_lowercase().starts_with("https://") && !cfg!(feature = "tls") {
                // Built without the feature, every https:// address is refused, nothing sent.
                let err = got.expect_err(&what);
                assert!(matches!(err, Error::Usage(ref m) if m.contains("without its tls feature")), "{what}: {err}");
                not_built += 1;
                continue;
            }
            match (go, got) {
                ("ok", Ok(c)) => {
                    // Where Go's transport dials: the host as written, the port as a number.
                    let dials = text(case, "dials");
                    let (host, port) = dials.rsplit_once(':').unwrap();
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    if (c.host(), u32::from(c.port())) == (host, port.parse::<u32>().unwrap()) {
                        agree += 1;
                    } else {
                        differ.push(format!("{what}: Go dials {dials}, this client {}:{}", c.host(), c.port()));
                    }
                }
                ("ok", Err(e)) => beyond.push(format!("{what}: {e}")),
                ("insecure", Err(Error::InsecureHttp(_))) | ("invalid", Err(Error::Usage(_))) => agree += 1,
                // Refused here for its form, where Go refuses it as cleartext to another
                // machine: refused either way, nothing sent.
                ("insecure", Err(e @ Error::Usage(_))) => {
                    agree += 1;
                    beyond.push(format!("{what}: refused for its form, as Go refuses it as cleartext: {e}"));
                }
                (go, got) => differ.push(format!("{what}: Go says {go}, this client {got:?}")),
            }
        }
    }

    assert!(differ.is_empty(), "{} of {total} judged otherwise than Go:\n{differ:#?}", differ.len());
    held_to(beyond);
    eprintln!("{agree} of {total} inputs judged as Go judges them ({not_built} https:// addresses not built in)");
}

/// A request Go refuses is refused before a connection opens: a listener on this machine
/// sees no connection at all, and the error says nothing was sent.
#[test]
fn a_request_go_refuses_never_reaches_the_daemon() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let c = Client::new(&format!("http://{}", l.local_addr().unwrap())).unwrap().with_token("secret-token").unwrap();
    let too_long = "a".repeat(plimsoll_client::tables::MAX_CODE_BYTES + 1);
    for (what, payload, floor) in [
        ("code over the limit", Payload::JavaScript { code: too_long, grant_profile: String::new() }, ""),
        ("empty code", Payload::JavaScript { code: String::new(), grant_profile: String::new() }, ""),
        ("the floor none", Payload::JavaScript { code: "1".into(), grant_profile: String::new() }, "none"),
        ("a cell in no language", Payload::Cell { language: "ruby".into(), code: "1".into(), files: vec![] }, ""),
        (
            "a project with an absolute file path",
            Payload::Project {
                grant_profile: String::new(),
                files: vec![File { path: "/etc/x".into(), content: String::new() }],
                steps: vec!["true".into()],
                artifacts: vec![],
            },
            "",
        ),
        (
            "a project with no steps",
            Payload::Project { grant_profile: String::new(), files: vec![], steps: vec![], artifacts: vec![] },
            "",
        ),
    ] {
        let err = c.run(&Request { payload, minimum_isolation: floor.into(), ..Request::default() }).expect_err(what);
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{what}: {err}");
        assert!(err.to_string().ends_with("nothing was sent"), "{what}: {err}");
        assert!(l.accept().is_err(), "{what}: a connection was opened");
    }
}

/// This machine's address on its network (the one a packet to a public address would leave
/// from), when it has one other than loopback. Connecting a UDP socket sends nothing.
fn own_network_address() -> Option<std::net::IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Cleartext to a host that is not this machine (by the Go client's rule) is refused when
/// the client is made, so no call can send the token or the code; asked for by name, it is
/// taken, and the daemon then receives both. Against a listener on this machine's own
/// network address, which is not loopback, so the rule treats it as another machine.
#[test]
fn cleartext_to_another_machine_sends_nothing_unless_asked_for() {
    for url in ["http://example.com:8746", "http://10.0.0.1:1", "http://[2001:db8::1]:1", "http://127.0.0.1.example:1"]
    {
        let err = Client::new(url).expect_err(url);
        assert!(matches!(err, Error::InsecureHttp(_)) && err.nothing_ran(), "{url}: {err}");
        assert!(err.to_string().contains("new_insecure_http") && err.to_string().ends_with("nothing was sent"));
        assert!(Client::new_insecure_http(url).is_ok(), "{url}");
    }
    for url in ["http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1", "http://[::ffff:127.0.0.1]:1"] {
        assert!(Client::new(url).is_ok(), "{url}: this machine");
    }
    let Some(ip) = own_network_address() else {
        eprintln!("no network address other than loopback here: the end-to-end half was not run");
        return;
    };
    let l = TcpListener::bind((ip, 0)).unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let err = Client::new(&base).expect_err("cleartext to this machine's network address");
    assert!(matches!(err, Error::InsecureHttp(_)), "{err}");
    l.set_nonblocking(true).unwrap();
    assert!(l.accept().is_err(), "a connection was opened");
    // Asked for by name: the call goes out, token and code in the clear.
    let c = Client::new_insecure_http(&base).unwrap().with_token("secret-token").unwrap();
    let call = std::thread::spawn(move || {
        c.run(&Request {
            payload: Payload::JavaScript { code: "1+1".into(), grant_profile: String::new() },
            ..Request::default()
        })
    });
    l.set_nonblocking(false).unwrap();
    let (mut sock, _) = l.accept().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&seen).contains("1+1") {
        let n = sock.read(&mut buf).unwrap();
        assert!(n > 0, "the connection closed before the request was read");
        seen.extend_from_slice(&buf[..n]);
    }
    assert!(String::from_utf8_lossy(&seen).contains("Authorization: Bearer secret-token"));
    assert!(String::from_utf8_lossy(&seen).contains(&format!("\r\nHost: {}\r\n", &base[7..])));
    drop(sock);
    assert!(call.join().unwrap().is_err(), "the listener answered nothing");
}

/// Without a port, `http://` takes 80 and `https://` 443 (with the tls feature), as the Go
/// and Python clients do; the table above holds the rest to Go's transport.
#[test]
fn an_address_without_a_port_takes_the_schemes_own() {
    let c = Client::new("http://127.0.0.1").unwrap();
    assert_eq!((c.host(), c.port()), ("127.0.0.1", 80));
    let c = Client::new("http://[::1]/").unwrap();
    assert_eq!((c.host(), c.port()), ("::1", 80));
    if cfg!(feature = "tls") {
        let c = Client::new("https://example.com").unwrap();
        assert_eq!((c.host(), c.port()), ("example.com", 443));
        let c = Client::new("https://[2001:db8::1]").unwrap();
        assert_eq!((c.host(), c.port()), ("2001:db8::1", 443));
    }
}

/// The `Host` header names the daemon as the address wrote it, an IPv6 address in its
/// brackets (Go sends the URL's host the same way); skipped where this machine has no IPv6
/// loopback.
#[test]
fn the_host_header_is_the_address_as_written() {
    let Ok(l) = TcpListener::bind("[::1]:0") else {
        eprintln!("no IPv6 loopback here: not run");
        return;
    };
    let base = format!("http://[::1]:{}/", l.local_addr().unwrap().port());
    let c = Client::new(&base).unwrap();
    let call = std::thread::spawn(move || {
        c.run(&Request {
            payload: Payload::JavaScript { code: "1".into(), grant_profile: String::new() },
            ..Request::default()
        })
    });
    let (mut sock, _) = l.accept().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&seen).contains("\r\n\r\n") {
        let n = sock.read(&mut buf).unwrap();
        assert!(n > 0, "the connection closed before the head was read");
        seen.extend_from_slice(&buf[..n]);
    }
    let want = format!("\r\nHost: [::1]:{}\r\n", &base[13..base.len() - 1]);
    assert!(String::from_utf8_lossy(&seen).contains(&want), "{}", String::from_utf8_lossy(&seen));
    drop(sock);
    assert!(call.join().unwrap().is_err());
}

/// An answer that repeats the bearer token (whoever wrote it was sent the token): the error
/// must not carry it into a log. Go's cases are the same (`client/secret_test.go`).
#[test]
fn no_error_prints_the_token() {
    const TOKEN: &str = "Tok-3f9a1c5e7B2d4680aa11";
    let refusal = format!(r#"{{"code":"unavailable","message":"nobody knows {TOKEN}"}}"#);
    let json = "Content-Type: application/json\r\n";
    for (what, answer) in [
        ("status line", format!("{TOKEN}\r\n\r\n")),
        ("version", format!("{TOKEN} 200 OK\r\n\r\n")),
        ("status code", format!("HTTP/1.1 {TOKEN} OK\r\n\r\n")),
        ("header line", format!("HTTP/1.1 200 OK\r\n{TOKEN}\r\n\r\n")),
        ("transfer encoding", format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {TOKEN}\r\n\r\n")),
        ("content length", format!("HTTP/1.1 200 OK\r\nContent-Length: {TOKEN}\r\n\r\n")),
        (
            "content type",
            format!(
                "HTTP/1.1 200 OK\r\nPlimsoll-Request-Id: $ID\r\nContent-Type: {TOKEN}\r\nContent-Length: 0\r\n\r\n"
            ),
        ),
        ("trailer", format!("HTTP/1.1 200 OK\r\n{json}Transfer-Encoding: chunked\r\n\r\n0\r\n{TOKEN}\r\n\r\n")),
        ("a refusal's message", format!("HTTP/1.1 503 No\r\n{json}Content-Length: {}\r\n\r\n{refusal}", refusal.len())),
        (
            "a refusal's trailer",
            format!("HTTP/1.1 503 No\r\n{json}Transfer-Encoding: chunked\r\n\r\n0\r\n{TOKEN}\r\n\r\n"),
        ),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let daemon = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut got = Vec::new();
            let mut b = [0; 4096];
            // The body of Describe is "{}", the request's last bytes.
            while !got.ends_with(b"\r\n\r\n{}") {
                let n = s.read(&mut b).unwrap();
                assert!(n > 0, "the request ended early");
                got.extend_from_slice(&b[..n]);
            }
            let got = String::from_utf8(got).unwrap();
            let id = got.split("Plimsoll-Request-Id: ").nth(1).unwrap().split("\r\n").next().unwrap().to_owned();
            s.write_all(answer.replace("$ID", &id).as_bytes()).unwrap();
            got
        });
        let err = Client::new(&url).unwrap().with_token(TOKEN).unwrap().describe().expect_err(what);
        assert!(daemon.join().unwrap().contains(&format!("Authorization: Bearer {TOKEN}\r\n")), "{what}: not sent");
        let shown = format!("{err} {err:?}");
        assert!(!shown.to_lowercase().contains(&TOKEN.to_lowercase()), "{what}: {shown}");
        assert!(!err.nothing_ran(), "{what}: {err}");
    }
}
