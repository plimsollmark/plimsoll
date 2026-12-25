// What one error answer's detail can cost (finding hunt-security-133): a detail is one JSON
// string, so the cap on an answer's values does not count the protobuf fields inside it, and
// a decoder that keeps every field holds 24 bytes for each 2 on the wire. The decoder reads
// them one by one. One test per file keeps the process's peak memory this test's own.

use plimsoll_client::answer::{decode_detail, error_from_wire};

/// How far `f` raises the process's resident memory above what it holds now, in KiB (Linux:
/// a 5 written to `/proc/self/clear_refs` starts `VmHWM`, the peak, again from there).
fn grown_by(f: impl FnOnce()) -> u64 {
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap()
    };
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = peak();
    f();
    peak() - before
}

/// `body` as field 1 of a message, length-delimited.
fn nested(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x0a];
    let mut n = body.len();
    while n > 0x7f {
        out.push(u8::try_from(n & 0x7f).unwrap() | 0x80);
        n >>= 7;
    }
    out.push(u8::try_from(n).unwrap());
    out.extend_from_slice(body);
    out
}

#[test]
fn a_detail_of_millions_of_fields_costs_no_memory_of_its_own() {
    // As many fields as a detail can bring through base64 in a 32 MiB answer: 12 million of
    // two bytes each, field 7 a varint of 0, which no detail here gives a meaning.
    let flat = [0x38, 0x00].repeat(12 << 20);
    let inner = nested(&flat);
    let grew = grown_by(|| {
        for kind in ["NotDispatched", "SessionEnded", "UnansweredCall", "SessionHeadMismatch"] {
            let kind = format!("plimsoll.v1.{kind}");
            for detail in [&flat, &inner] {
                decode_detail(&kind, detail).expect("a kind this client reads").expect("unknown fields are skipped");
            }
        }
        for detail in [&flat, &inner] {
            decode_detail("google.rpc.RetryInfo", detail).unwrap().unwrap();
        }
    });
    eprintln!("{} fields in {} MiB: the peak grew {grew} KiB", 12 << 20, flat.len() >> 20);
    // A list of the fields, 24 bytes each, is 288 MiB; the decoder keeps none, so the 8 MiB
    // allowed is slack.
    assert!(grew < 8 * 1024, "the peak grew {grew} KiB");

    // The whole error answer, just under the client's 32 MiB limit: the detail's text is held
    // as JSON, once more without line breaks, and decoded, which stays under 100 MB
    // beyond the answer's own bytes (the README states 150).
    let value = "OAA4ADgA".repeat((4 << 20) - 32); // base64 of three of those fields
    let body = format!(r#"{{"code":"internal","details":[{{"type":"plimsoll.v1.NotDispatched","value":"{value}"}}]}}"#);
    let grew = grown_by(|| {
        let e = error_from_wire(500, body.as_bytes(), true, None);
        assert_eq!(e.not_dispatched.as_deref(), Some("unknown"), "the detail was not read: {e}");
    });
    eprintln!("an error answer of {} bytes: the peak grew {grew} KiB", body.len());
    assert!(grew < 100_000_000 / 1024, "the peak grew {grew} KiB");
}
