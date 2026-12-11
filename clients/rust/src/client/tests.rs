use super::*;

// Finding rust-client-6: a resolver that does not answer cannot hold a call past its
// deadline. The standard library's lookup takes no timeout, so this stands one in.
#[test]
fn a_lookup_that_does_not_answer_ends_at_the_deadline() {
    let started = Instant::now();
    let slow: fn(&str, u16) -> io::Result<Vec<SocketAddr>> = |_, _| {
        std::thread::sleep(Duration::from_secs(5));
        Ok(Vec::new())
    };
    let err = resolve_with("daemon.example", 80, started + Duration::from_millis(200), slow).unwrap_err();
    let took = started.elapsed();
    assert!(matches!(&err, Error::NotSent(e) if e.kind() == io::ErrorKind::TimedOut), "{err}");
    assert!(err.nothing_ran());
    assert!(took < Duration::from_secs(2), "the lookup held the call {took:?}");
    // An IP address is not looked up at all; a name the resolver answers is taken.
    let never: fn(&str, u16) -> io::Result<Vec<SocketAddr>> = |_, _| unreachable!("an IP address is not looked up");
    let got = resolve_with("::1", 9, Instant::now() + Duration::from_secs(1), never).unwrap();
    assert_eq!(got, vec![SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 9))]);
    let local = resolve("localhost", 9, Instant::now() + Duration::from_secs(5)).unwrap();
    assert!(local.iter().all(|a| a.ip().is_loopback() && a.port() == 9), "{local:?}");
}
