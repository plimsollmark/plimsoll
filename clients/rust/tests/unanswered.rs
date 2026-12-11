// The UnansweredCall error detail, decoded by hand here, against Go's own protobuf encoder:
// testdata/unanswered-details.json holds each golden record (and one that sets every field at
// the edge of its type) as the detail a daemon attaches, written by testdata/unanswered.go.

mod common;

use common::{list, load, text};
use plimsoll_client::answer::error_from_wire;
use plimsoll_client::base64;
use plimsoll_client::json;
use plimsoll_client::wire::{Record, quote};

fn body(code: &str, details: &[(&str, &str)]) -> String {
    let ds: Vec<String> =
        details.iter().map(|(t, v)| format!("{{\"type\":{},\"value\":{}}}", quote(t), quote(v))).collect();
    format!("{{\"code\":{},\"message\":\"m\",\"details\":[{}]}}", quote(code), ds.join(","))
}

fn decoded(detail: &str) -> Option<Record> {
    let b = body("deadline_exceeded", &[("plimsoll.v1.UnansweredCall", detail)]);
    error_from_wire(504, b.as_bytes(), true, None).unanswered.map(|r| *r)
}

fn encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &x)| n | u32::from(x) << (16 - 8 * i));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

#[test]
fn every_reference_detail_decodes_to_its_record() {
    let f = load("clients/rust/testdata/unanswered-details.json");
    let details = list(&f, "details");
    assert_eq!(details.len(), 5);
    for d in details {
        let want = Record::from_json(d.get("record").unwrap()).unwrap();
        let got = decoded(text(d, "detail")).unwrap_or_else(|| panic!("{}: not decoded", text(d, "name")));
        assert_eq!(got, want, "{}", text(d, "name"));
    }
    eprintln!("unanswered-details.json: {} details decoded as Go encoded them", details.len());
}

#[test]
fn fields_this_client_does_not_know_are_skipped() {
    let f = load("clients/rust/testdata/unanswered-details.json");
    let d = &list(&f, "details")[0];
    let want = Record::from_json(d.get("record").unwrap()).unwrap();
    let mut b = base64::decode(text(d, "detail")).unwrap();
    // An outer field 7 of each wire type a newer daemon could add: varint, 64-bit, bytes,
    // 32-bit. And inside the record a field 99 sent as a varint where a string is known is
    // no different from an unknown one.
    b.extend_from_slice(&[0x38, 0x96, 0x01, 0x39, 1, 2, 3, 4, 5, 6, 7, 8, 0x3a, 2, b'h', b'i', 0x3d, 9, 9, 9, 9]);
    assert_eq!(decoded(&encode(&b)), Some(want.clone()), "unknown outer fields");
    // A known string field (2, request_sha256) sent as a varint is skipped, as Go skips a
    // field of a wire type its number does not have.
    let whole = base64::decode(text(d, "detail")).unwrap();
    assert_eq!(whole[0], 0x0a, "field 1, length-delimited");
    let skip = 1 + whole[1..].iter().take_while(|&&c| c & 0x80 != 0).count() + 1;
    let mut inner = whole[skip..].to_vec();
    inner.extend_from_slice(&[0x10, 0x05]);
    let mut outer = vec![0x0a];
    outer.extend_from_slice(&varint(inner.len()));
    outer.extend_from_slice(&inner);
    assert_eq!(decoded(&encode(&outer)).map(|r| r.request_sha256), Some(want.request_sha256));
}

fn varint(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = u8::try_from(n & 0x7f).unwrap();
        n >>= 7;
        if n == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

#[test]
fn a_broken_or_marked_detail_states_no_record() {
    let f = load("clients/rust/testdata/unanswered-details.json");
    let good = text(&list(&f, "details")[0], "detail").to_owned();
    let b = base64::decode(&good).unwrap();
    let mut n = 0;
    // Cut short, a string that is not UTF-8, a varint that never ends, not base64.
    let mut bad_utf8 = vec![0x0a, 5, 0x22, 3, 0xff, 0xfe, 0xfd];
    bad_utf8.truncate(7);
    for (what, detail) in [
        ("cut short", encode(&b[..b.len() - 3])),
        ("not UTF-8", encode(&bad_utf8)),
        ("an endless varint", encode(&[0x0a, 3, 0x08, 0xff, 0xff])),
        ("not base64", "*not base64*".to_owned()),
    ] {
        assert_eq!(decoded(&detail), None, "{what}");
        n += 1;
    }
    // Marked not dispatched: nothing ran, so there is no call to record.
    let marked =
        body("failed_precondition", &[("plimsoll.v1.UnansweredCall", &good), ("plimsoll.v1.NotDispatched", "CAI=")]);
    assert!(error_from_wire(400, marked.as_bytes(), true, None).unanswered.is_none(), "marked");
    // Not bound to the request: nothing it says is believed.
    let b = body("deadline_exceeded", &[("plimsoll.v1.UnansweredCall", &good)]);
    assert!(error_from_wire(504, b.as_bytes(), false, None).unanswered.is_none(), "unbound");
    n += 2;
    eprintln!("{n} broken, marked or unbound details state no record");
}

// A record's JSON form, as this crate writes it, reads back to the same record.
#[test]
fn records_round_trip_through_their_json_form() {
    let mut n = 0;
    for (_, g) in std::iter::once(("golden".to_owned(), load("record/testdata/golden.json"))).chain(common::published())
    {
        for v in list(&g, "records") {
            let r = Record::from_json(v.get("record").unwrap()).unwrap();
            assert_eq!(Record::from_json(&json::parse(&r.to_json()).unwrap()).unwrap(), r);
            n += 1;
        }
    }
    let f = load("clients/rust/testdata/unanswered-details.json");
    for d in list(&f, "details") {
        let r = Record::from_json(d.get("record").unwrap()).unwrap();
        assert_eq!(Record::from_json(&json::parse(&r.to_json()).unwrap()).unwrap(), r);
        n += 1;
    }
    eprintln!("{n} records round-trip through their JSON form");
}
