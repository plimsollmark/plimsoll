// What one answer's headers can cost (review finding rust-client-3): they have a budget of
// their own, far under the answer's, and a count, so 32 MiB of tiny header lines (which once
// raised one call's peak memory by 640 MiB) is refused after the first 64 KiB. One test per
// file keeps the process's peak memory this test's own.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

use plimsoll_client::client::{Client, Error};

/// The process's peak resident memory, in KiB (Linux: `VmHWM` in /proc/self/status).
fn peak_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// A description, as a daemon of this client's protocol answers Describe.
const BODY: &str = r#"{"sandbox":"stub","isolation":"process","protocol":9}"#;

/// Serves one call on 127.0.0.1 with `head` (the status line and headers, with `$ID` for
/// the request's ID) and a description, and returns the daemon's URL.
fn serve(head: String) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let (mut id, mut len) = (String::new(), 0usize);
        loop {
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(v) = line.strip_prefix("Plimsoll-Request-Id: ") {
                v.trim().clone_into(&mut id);
            }
            if let Some(v) = line.strip_prefix("Content-Length: ") {
                len = v.trim().parse().unwrap();
            }
        }
        let mut b = vec![0; len];
        r.read_exact(&mut b).unwrap();
        // The client stops reading at its budget and closes; the rest of the write fails.
        let _ = s.write_all(head.replacen("$ID", &id, 1).as_bytes());
        let _ = s.write_all(format!("Content-Length: {}\r\n\r\n{BODY}", BODY.len()).as_bytes());
    });
    format!("http://{addr}")
}

fn describe(head: String) -> Result<plimsoll_client::wire::Describe, Error> {
    Client::new(&serve(head)).unwrap().describe()
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nPlimsoll-Request-Id: $ID\r\n";

#[test]
fn an_answers_headers_have_a_budget_and_a_count_of_their_own() {
    // 32 MiB of four-byte header lines, under the answer's limit: refused once the headers
    // pass 64 KiB. Built before the peak is read, so the peak it raises is the client's.
    let flood = OK.to_owned() + &"a:\r\n".repeat((32 << 20) / 4 - 64);
    let before = peak_kib();
    let err = describe(flood).expect_err("32 MiB of headers");
    let grew = peak_kib().saturating_sub(before);
    assert!(matches!(err, Error::Malformed(_)) && err.to_string().contains("header"), "{err}");
    assert!(!err.nothing_ran());
    assert!(grew < 16 * 1024, "the peak grew {} MiB", grew / 1024);

    // Just over the byte budget, in few lines, and just over the count, in few bytes.
    let long = OK.to_owned() + &format!("X-A: {}\r\n", "a".repeat(8000)).repeat(9);
    let err = describe(long).expect_err("headers over 64 KiB");
    assert!(matches!(err, Error::Malformed(_)), "{err}");
    let many = OK.to_owned() + &"a:\r\n".repeat(128);
    let err = describe(many).expect_err("more than 128 header lines");
    assert!(matches!(err, Error::Malformed(_)) && err.to_string().contains("header lines"), "{err}");

    // Under both: read.
    let fine = OK.to_owned() + &format!("X-A: {}\r\n", "a".repeat(8000)).repeat(7) + &"a:\r\n".repeat(100);
    let d = describe(fine).expect("headers under both limits");
    assert_eq!(d.sandbox, "stub");
    eprintln!("32 MiB of header lines refused; the peak grew {} MiB", grew / 1024);
}
