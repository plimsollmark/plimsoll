// The client's https:// path (built only with the `tls` feature) against a TLS server on
// 127.0.0.1 run by the test itself with rustls' own server half. The certificates are made
// fresh for each run by testdata/tls-certs.sh (two throwaway test authorities, five server
// certificates), into Cargo's target directory; none is committed.
//
// Each refusal is checked three ways: the error says nothing was sent (and is the
// certificate error expected), and the server, which records every byte it receives and
// everything it decrypts, saw no request and no token.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use plimsoll_client::client::{Client, Error};
use plimsoll_client::json;
use plimsoll_client::record::{record_digest, request_digest, result_digest};
use plimsoll_client::wire::{File, Payload, Record, Request, Response, quote};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{CertificateError, ServerConfig, ServerConnection};

const TOKEN: &str = "rust-tls-test-token-7f3a91c2";

/// The certificates, made once per test run.
fn certs() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("tls-certs");
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/tls-certs.sh");
        let out =
            std::process::Command::new(&script).arg(&dir).output().expect("testdata/tls-certs.sh (needs openssl)");
        assert!(out.status.success(), "tls-certs.sh: {}", String::from_utf8_lossy(&out.stderr));
        dir
    })
}

fn cert(name: &str) -> PathBuf {
    certs().join(name)
}

/// What the server saw on one connection.
#[derive(Default)]
struct Seen {
    /// Every byte received, before any decryption.
    raw: Vec<u8>,
    /// Everything decrypted after a handshake that succeeded.
    plain: Vec<u8>,
    handshake_ok: bool,
}

/// The server's socket, recording every byte it reads.
struct Recording {
    tcp: TcpStream,
    raw: Arc<Mutex<Vec<u8>>>,
    /// Each byte written alone after this pause, when set: a server that trickles its
    /// handshake.
    trickle: Option<Duration>,
}

impl Read for Recording {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.tcp.read(buf)?;
        self.raw.lock().unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

impl Write for Recording {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.trickle {
            Some(gap) if !buf.is_empty() => {
                thread::sleep(gap);
                self.tcp.write(&buf[..1])
            }
            _ => self.tcp.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

fn server_config(name: &str) -> Arc<ServerConfig> {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(cert(&format!("{name}.pem"))).unwrap().map(Result::unwrap).collect();
    let key = PrivateKeyDer::from_pem_file(cert(&format!("{name}.key"))).unwrap();
    let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Reads one HTTP request (head and body) from `r`: its request ID and its JSON body.
fn read_call(r: &mut impl BufRead) -> Option<(String, Request, Vec<u8>)> {
    let (mut id, mut length, mut all) = (String::new(), 0usize, Vec::new());
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).ok()? == 0 {
            return None;
        }
        all.extend_from_slice(line.as_bytes());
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
    r.read_exact(&mut body).ok()?;
    all.extend_from_slice(&body);
    Some((id, Request::from_json(&json::parse_bytes(&body).unwrap(), false).unwrap(), all))
}

/// The honest answer's JSON for `req`: a snippet that printed "2\n", with its record (as in
/// `tests/fake_daemon.rs`).
fn honest(req: &Request) -> String {
    let resp_json = |record: &str| {
        format!(
            r#"{{"sandbox":"wasm","isolation":"process","daemonVersion":"v0.28.0","durationMs":"3","javascript":{{"stdout":"Mgo="}}{record}}}"#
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
        r#","record":{{"version":6,"requestSha256":{},"resultSha256":{},"provider":"wasm","isolation":"process","daemonVersion":"v0.28.0","startedUnixMs":"1790000000000","endedUnixMs":"1790000000003","recordSha256":{}}}"#,
        quote(&r.request_sha256),
        quote(&r.result_sha256),
        quote(&r.sha256)
    ))
}

/// How the test server behaves on its one connection.
#[derive(Clone, Copy)]
enum Serve {
    /// The handshake with the named certificate, then an honest answer.
    Cert(&'static str),
    /// The handshake with the good certificate, each byte the server writes sent alone
    /// after this pause.
    Trickle(Duration),
    /// Reads the client's first bytes and answers nothing for this long, then closes.
    Stall(Duration),
}

/// A TLS server on 127.0.0.1 for one connection; its port, and what it saw once it ends.
fn serve(how: Serve) -> (u16, mpsc::Receiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let config = match how {
        Serve::Cert(name) => Some(server_config(name)),
        Serve::Trickle(_) => Some(server_config("good")),
        Serve::Stall(_) => None,
    };
    thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let raw = Arc::new(Mutex::new(Vec::new()));
        let trickle = if let Serve::Trickle(gap) = how { Some(gap) } else { None };
        let mut sock = Recording { tcp, raw: Arc::clone(&raw), trickle };
        let mut seen = Seen::default();
        if let Serve::Stall(wait) = how {
            let mut b = [0u8; 4096];
            let _ = sock.read(&mut b);
            thread::sleep(wait);
        } else {
            let mut conn = ServerConnection::new(config.unwrap()).unwrap();
            let mut ok = true;
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    ok = false;
                    break;
                }
            }
            seen.handshake_ok = ok;
            if ok {
                let mut tls = rustls::StreamOwned::new(conn, sock);
                let mut r = BufReader::new(&mut tls);
                if let Some((id, req, all)) = read_call(&mut r) {
                    seen.plain = all;
                    let body = honest(&req);
                    let out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: {id}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(out.as_bytes());
                    let _ = tls.flush();
                } else {
                    // Whatever arrived after the handshake, though it was not a whole request.
                    let mut rest = Vec::new();
                    let _ = r.read_to_end(&mut rest);
                    seen.plain = rest;
                }
            }
        }
        seen.raw.clone_from(&raw.lock().unwrap());
        let _ = tx.send(seen);
    });
    (port, rx)
}

fn snippet() -> Request {
    Request {
        payload: Payload::JavaScript { code: "console.log(1+1)".into(), grant_profile: String::new() },
        ..Request::default()
    }
}

/// A client of `https://<host>:<port>` with the token and the test authority trusted.
fn client(host: &str, port: u16) -> Client {
    Client::new(&format!("https://{host}:{port}"))
        .unwrap()
        .with_token(TOKEN)
        .unwrap()
        .with_root_certificate_file(cert("ca.pem"))
        .unwrap()
        .with_timeout(Duration::from_secs(5))
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// The certificate error inside a refusal, if it is one.
fn certificate_error(err: &Error) -> Option<CertificateError> {
    let Error::NotSent(io) = err else { return None };
    match io.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::InvalidCertificate(e) => Some(e.clone()),
        _ => None,
    }
}

/// Runs against a server presenting `name`'s certificate and checks the refusal: nothing
/// sent, by the error and by what the server saw. Returns the certificate error.
fn refused(name: &'static str) -> CertificateError {
    let (port, seen) = serve(Serve::Cert(name));
    let err = client("127.0.0.1", port).run(&snippet()).expect_err(name);
    assert!(matches!(err, Error::NotSent(_)), "{name}: {err}");
    assert!(err.nothing_ran(), "{name}");
    assert!(err.to_string().contains("nothing was sent"), "{name}: {err}");
    let seen = seen.recv_timeout(Duration::from_secs(10)).expect("the server ends");
    assert!(!seen.handshake_ok, "{name}: the server finished a handshake");
    assert!(seen.plain.is_empty(), "{name}: the server decrypted {} bytes", seen.plain.len());
    assert!(!contains(&seen.raw, TOKEN) && !contains(&seen.raw, "POST "), "{name}: request bytes on the wire");
    certificate_error(&err).unwrap_or_else(|| panic!("{name}: not a certificate error: {err}"))
}

#[test]
fn a_daemon_with_a_certificate_from_a_trusted_authority_is_reached() {
    for host in ["127.0.0.1", "localhost"] {
        let (port, seen) = serve(Serve::Cert("good"));
        let c = client(host, port);
        assert!(c.https());
        let got = c.run(&snippet()).unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(got.record().provider, "wasm");
        let seen = seen.recv_timeout(Duration::from_secs(10)).unwrap();
        // The request crossed encrypted: the token reached the server, decrypted, and is
        // nowhere in the bytes on the wire.
        assert!(contains(&seen.plain, &format!("Authorization: Bearer {TOKEN}\r\n")), "{host}");
        assert!(!contains(&seen.raw, TOKEN) && !contains(&seen.raw, "console.log"), "{host}: plaintext on the wire");
    }
}

#[test]
fn a_certificate_for_another_name_is_refused_before_anything_is_sent() {
    let e = refused("wrongname");
    assert!(matches!(e, CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }), "{e:?}");
}

#[test]
fn an_expired_certificate_is_refused_before_anything_is_sent() {
    let e = refused("expired");
    assert!(matches!(e, CertificateError::Expired | CertificateError::ExpiredContext { .. }), "{e:?}");
}

#[test]
fn a_self_signed_certificate_is_refused_before_anything_is_sent() {
    assert_eq!(refused("selfsigned"), CertificateError::UnknownIssuer);
}

#[test]
fn a_certificate_from_an_unknown_authority_is_refused_before_anything_is_sent() {
    assert_eq!(refused("unknown"), CertificateError::UnknownIssuer);
}

#[test]
fn without_the_operator_root_the_test_authority_is_not_trusted() {
    // The good certificate, but the client was not given the test authority: the system's
    // roots alone do not vouch for it, and nothing is trusted on first sight.
    let (port, seen) = serve(Serve::Cert("good"));
    let err = Client::new(&format!("https://127.0.0.1:{port}")).unwrap().with_token(TOKEN).unwrap().run(&snippet());
    let err = err.expect_err("an authority the client was not given");
    assert_eq!(certificate_error(&err), Some(CertificateError::UnknownIssuer), "{err}");
    assert!(err.nothing_ran());
    let seen = seen.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(seen.plain.is_empty() && !contains(&seen.raw, TOKEN));
}

#[test]
fn a_second_root_file_adds_to_the_first() {
    // Both authorities trusted: each server is reached, so the second file removed nothing.
    for name in ["good", "unknown"] {
        let (port, _seen) = serve(Serve::Cert(name));
        let c = client("127.0.0.1", port).with_root_certificate_file(cert("stranger.pem")).unwrap();
        c.run(&snippet()).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn a_handshake_that_stalls_or_trickles_ends_at_the_deadline() {
    // Silent for 20 s after the client's first message; or the real handshake, one byte
    // every 0.25 s, so no single read waits long but the handshake would take minutes.
    for how in [Serve::Stall(Duration::from_secs(20)), Serve::Trickle(Duration::from_millis(250))] {
        let (port, seen) = serve(how);
        let c = client("127.0.0.1", port).with_timeout(Duration::from_secs(1));
        let started = Instant::now();
        let err = c.run(&snippet()).expect_err("a handshake slower than the deadline");
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1800), "the call took {took:?} with a 1 s deadline");
        assert!(matches!(err, Error::NotSent(_)) && err.nothing_ran(), "{err}");
        drop(seen);
    }
}

#[test]
fn the_token_never_appears_on_a_refused_connection() {
    // Every refusal above, with the token set: neither the bytes on the wire nor anything
    // the server could decrypt hold it.
    for name in ["wrongname", "expired", "selfsigned", "unknown"] {
        let (port, seen) = serve(Serve::Cert(name));
        let _ = client("127.0.0.1", port).run(&snippet()).expect_err(name);
        let seen = seen.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(!contains(&seen.raw, TOKEN), "{name}: the token is on the wire");
        assert!(!contains(&seen.plain, TOKEN), "{name}: the server decrypted the token");
    }
    let (port, seen) = serve(Serve::Stall(Duration::from_millis(1500)));
    let _ = client("127.0.0.1", port).with_timeout(Duration::from_millis(500)).run(&snippet()).expect_err("stall");
    let seen = seen.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(!contains(&seen.raw, TOKEN), "stall: the token is on the wire");
}

#[test]
fn a_root_file_that_is_not_one_is_refused() {
    let c = || Client::new("https://127.0.0.1:1").unwrap();
    for (what, path) in [
        ("a file that does not exist", cert("none.pem")),
        ("a key, not a certificate", cert("good.key")),
        ("an empty file", PathBuf::from("/dev/null")),
    ] {
        let err = c().with_root_certificate_file(&path).expect_err(what);
        assert!(matches!(err, Error::Usage(_)) && err.nothing_ran(), "{what}: {err}");
    }
    // A root is for an https:// daemon.
    let err = Client::new("http://127.0.0.1:1").unwrap().with_root_certificate_file(cert("ca.pem")).expect_err("http");
    assert!(matches!(err, Error::Usage(_)), "{err}");
    assert!(!Client::new("http://127.0.0.1:1").unwrap().https());
}

// An answer that comes before the whole request was sent is read over TLS too: the server
// refuses after the headers, ends its side, and closes half a second later with the body
// unread, as Go's HTTP server does, so the client's upload fails with the answer waiting.
#[test]
fn an_answer_before_the_upload_ends_is_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = 3;
    let server = thread::spawn(move || {
        for tcp in listener.incoming().take(calls) {
            let tcp = tcp.unwrap();
            let conn = ServerConnection::new(server_config("good")).unwrap();
            let mut r = BufReader::with_capacity(1024, rustls::StreamOwned::new(conn, tcp));
            let mut id = String::new();
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if let Some(v) = line.strip_prefix("Plimsoll-Request-Id: ") {
                    v.trim().clone_into(&mut id);
                }
                if line.trim_end().is_empty() {
                    break;
                }
            }
            let body = r#"{"code":"unauthenticated","message":"invalid or expired token"}"#;
            let s = r.get_mut();
            write!(
                s,
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: {id}\r\n\
                 Plimsoll-Not-Dispatched: permission\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            s.conn.send_close_notify();
            s.flush().unwrap();
            s.sock.shutdown(std::net::Shutdown::Write).unwrap();
            thread::sleep(Duration::from_millis(500));
        }
    });
    let file = |i| File { path: format!("f{i}"), content: "a".repeat(1 << 20) };
    let payload = Payload::Project {
        grant_profile: String::new(),
        files: (0..4).map(file).collect(),
        steps: vec!["true".into()],
        artifacts: vec![],
    };
    for _ in 0..calls {
        let err = client("127.0.0.1", port).run(&Request { payload: payload.clone(), ..Request::default() });
        let err = err.expect_err("a refusal");
        assert!(err.code() == "unauthenticated" && err.nothing_ran(), "{err}");
    }
    server.join().unwrap();
}
