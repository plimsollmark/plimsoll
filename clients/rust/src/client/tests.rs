use super::*;
use crate::json::Value;
use crate::wire::{File, Payload, quote};

// Finding rust-client-6: a resolver that does not answer cannot hold a call past its
// deadline. The standard library's lookup takes no timeout, so this stands one in.
#[test]
fn a_lookup_that_does_not_answer_ends_at_the_deadline() {
    let started = Instant::now();
    let slow: Lookup = |_, _| {
        std::thread::sleep(Duration::from_secs(5));
        Ok(Vec::new())
    };
    let err = resolve("daemon.example", 80, started + Duration::from_millis(200), slow).unwrap_err();
    let took = started.elapsed();
    assert!(matches!(&err, Error::NotSent(e) if e.kind() == io::ErrorKind::TimedOut), "{err}");
    assert!(err.nothing_ran());
    assert!(took < Duration::from_secs(2), "the lookup held the call {took:?}");
    // An IP address is not looked up at all; a name the resolver answers is taken.
    let never: Lookup = |_, _| unreachable!("an IP address is not looked up");
    let got = resolve("::1", 9, Instant::now() + Duration::from_secs(1), never).unwrap();
    assert_eq!(got, vec![SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 9))]);
    let local = resolve("localhost", 9, Instant::now() + Duration::from_secs(5), system_lookup).unwrap();
    assert!(local.iter().all(|a| a.ip().is_loopback() && a.port() == 9), "{local:?}");
}

// Finding hunt-quality-215: a timeout no deadline can hold (Duration::MAX, "never") once
// panicked on every call adding it to the clock; it now means a deadline longer than any
// call, and the call fails as its connection does.
#[test]
fn a_timeout_too_long_for_the_clock_does_not_panic() {
    let c = Client::new("http://127.0.0.1:1").unwrap().with_timeout(Duration::MAX);
    let err = c.describe().unwrap_err();
    assert!(err.nothing_ran(), "{err}");
}

/// `connect_one` over 10.0.0.1, 10.0.0.2, ..., each accepting (true) or failing: its outcome, and
/// each address tried with the whole seconds it was given.
fn tries(accepts: &[bool], total: Duration) -> (io::Result<()>, Vec<(u8, u128)>) {
    let addrs: Vec<_> = (1..).zip(accepts).map(|(n, _)| SocketAddr::from(([10, 0, 0, n], 1))).collect();
    let mut seen = Vec::new();
    let got = connect_one(&addrs, Instant::now() + total, |a, given| {
        let IpAddr::V4(ip) = a.ip() else { unreachable!("an IPv4 address") };
        let n = ip.octets()[3];
        seen.push((n, (given.as_millis() + 500) / 1000));
        if accepts[usize::from(n) - 1] { Ok(()) } else { Err(io::ErrorKind::TimedOut.into()) }
    });
    (got, seen)
}

// Finding hunt-quality-826: an address that never answers once took the call's whole time.
#[test]
fn each_address_is_given_ten_seconds_at_most() {
    let (got, seen) = tries(&[false, true], Duration::from_secs(420));
    assert!(got.is_ok());
    assert_eq!(seen, [(1, 10), (2, 10)]);
    let (got, seen) = tries(&[true], Duration::from_secs(4));
    assert!(got.is_ok());
    assert_eq!(seen, [(1, 4)]);
    let (got, seen) = tries(&[false, false], Duration::from_secs(420));
    assert_eq!((got.unwrap_err().kind(), seen.len()), (io::ErrorKind::TimedOut, 2));
}

// A daemon 300 ms away answered 300 ms later than it had to: the request's body waited for the
// daemon's word that its headers had come.
#[test]
fn a_connection_sends_the_body_without_waiting_a_round_trip() {
    let daemon = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = connect(&daemon.local_addr().unwrap(), Duration::from_secs(5)).unwrap();
    assert!(stream.nodelay().unwrap());
}

#[test]
fn a_deadline_that_has_passed_tries_no_address() {
    let (got, seen) = tries(&[true], Duration::ZERO);
    assert_eq!((got.unwrap_err().kind(), seen.len()), (io::ErrorKind::TimedOut, 0));
}

/// The network daemons, by case (`PLIMSOLL_NETWORK`, which `go test ./clients/rust` serves).
static NETWORK: std::sync::OnceLock<Value> = std::sync::OnceLock::new();

/// A name lookup that answers a case's host with the addresses the daemon gives it.
fn network_lookup(name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let Some(Value::Object(daemons)) = NETWORK.get() else { return Err(io::ErrorKind::NotFound.into()) };
    let host = format!("http://{name}:{port}");
    let found = daemons.iter().find(|(_, d)| d.get("url").and_then(Value::as_str) == Some(&host));
    let addresses = found.and_then(|(_, d)| d.get("addresses")).and_then(Value::as_array).unwrap_or_default();
    Ok(addresses.iter().map(|a| SocketAddr::new(a.as_str().unwrap().parse().unwrap(), port)).collect())
}

/// What this client says of one case of a bad network, as JSON: the keys its expect names.
fn network_says(case: &Value, url: &str) -> String {
    let ms = |key: &str| match case.get(key) {
        Some(Value::Number(n)) => Duration::from_millis(n.parse().unwrap()),
        _ => panic!("the case states no {key}"),
    };
    let mut client = Client::new_insecure_http(url).unwrap().with_timeout(ms("timeoutMs"));
    client.lookup = network_lookup;
    let started = Instant::now();
    let failed = if case.get("send").and_then(Value::as_str) == Some("project") {
        let file = |i| File { path: format!("f{i}"), content: "a".repeat(1 << 20) };
        let payload = Payload::Project {
            grant_profile: String::new(),
            files: (0..4).map(file).collect(),
            steps: vec!["true".into()],
            artifacts: vec![],
        };
        client.run(&Request { payload, ..Request::default() }).err()
    } else {
        client.describe().err()
    };
    let took = started.elapsed();
    let mark = match &failed {
        Some(Error::Call(e)) => e.not_dispatched.as_deref().unwrap_or(""),
        Some(Error::NotSent(_)) => "environment",
        Some(e) if e.nothing_ran() => "request",
        _ => "",
    };
    println!("{:?}: {took:?}: {failed:?}", case.get("name"));
    let Some(Value::Object(expect)) = case.get("expect") else { panic!("the case expects nothing") };
    let said: Vec<String> = expect
        .iter()
        .map(|(key, _)| match key.as_str() {
            "code" => format!("\"code\":{}", quote(failed.as_ref().map_or("", Error::code))),
            "notDispatched" => format!("\"notDispatched\":{}", quote(mark)),
            "within" => format!("\"within\":{}", took <= ms("withinMs")),
            other => panic!("the case expects {other:?}, which this runner does not say"),
        })
        .collect();
    format!("{{{}}}", said.join(","))
}

// The shared cases of a bad network (internal/clientsuite/testdata/network.json, whose about
// lines say what each field means). The verdicts are judged by clients/rust/client_test.go
// (internal/clientcases), which holds each to the file or to a stated difference. This runner
// is inside the crate because it stands in the name lookup.
#[test]
fn the_shared_cases_of_a_bad_network() {
    let Ok(served) = std::env::var("PLIMSOLL_NETWORK") else {
        eprintln!("PLIMSOLL_NETWORK is not set: nothing checked (go test ./clients/rust serves the daemons)");
        return;
    };
    let daemons = NETWORK.get_or_init(|| json::parse(&served).unwrap());
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../internal/clientsuite/testdata/network.json");
    let file = json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file.get("cases").and_then(Value::as_array).unwrap();
    let verdicts = std::env::var("PLIMSOLL_CASE_VERDICTS").ok();
    // Together, since most of a case's time is waiting.
    let lines: Vec<String> = std::thread::scope(|scope| {
        let calls: Vec<_> = cases
            .iter()
            .map(|case| {
                scope.spawn(move || {
                    let name = case.get("name").and_then(Value::as_str).unwrap();
                    let url = daemons.get(name).and_then(|d| d.get("url")).and_then(Value::as_str).unwrap();
                    let id = quote(&format!("network/{name}"));
                    format!("{{\"id\":{id},\"path\":\"network\",\"says\":{}}}\n", network_says(case, url))
                })
            })
            .collect();
        calls.into_iter().map(|c| c.join().unwrap()).collect()
    });
    if let Some(to) = verdicts {
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(to).unwrap();
        f.write_all(lines.concat().as_bytes()).unwrap();
    }
}
