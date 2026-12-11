// A file call as this client sends it: the JSON a call is written as reads back (through the
// same reader that reads a stored request) as the call that was sent, and a call the
// protocol would refuse is refused here, before anything is sent. The shared cases
// (tests/shared_cases.rs) run the calls against a daemon.

use plimsoll_client::json;
use plimsoll_client::validate;
use plimsoll_client::wire::{FilesOp, FilesRun, Payload, Request};

fn call(scope: i32, op: FilesOp) -> Request {
    Request {
        protocol: 9,
        payload: Payload::Files(FilesRun { scope, op }),
        session_id: Some("s".into()),
        ..Request::default()
    }
}

fn every_operation() -> Vec<FilesOp> {
    let name = vec![0xff, 0xfe, b'\n', b'x'];
    vec![
        FilesOp::Stat { path: name.clone() },
        FilesOp::Read { path: name.clone(), offset: u64::MAX, max_bytes: u32::MAX },
        FilesOp::Write { path: name.clone(), content: vec![0, 1, 2, 255], mode: 3, make_parents: true },
        FilesOp::List {
            path: name.clone(),
            recursive: true,
            glob: b"*.rs".to_vec(),
            after: name.clone(),
            budget_bytes: 7,
        },
        FilesOp::ReadMany { paths: vec![name.clone(), b"b".to_vec()], max_bytes_each: 5, budget_bytes: 9 },
        FilesOp::MakeDir { path: name.clone(), parents: true },
        FilesOp::Remove { path: name.clone(), dir: true },
        FilesOp::Rename { from_path: name.clone(), to_path: b"to".to_vec(), replace: true },
        FilesOp::Join {
            path: name,
            pieces: vec![b"p1".to_vec(), b"p2".to_vec()],
            mode: 2,
            make_parents: true,
            sha256: vec![7; 32],
        },
    ]
}

#[test]
fn every_operation_reads_back_as_it_was_sent() {
    for op in every_operation() {
        for scope in [1, 2] {
            let sent = call(scope, op.clone());
            assert_eq!(validate::request(&sent), Ok(()), "{}", op.word());
            let text = sent.to_json();
            let back = Request::from_json(&json::parse(&text).unwrap(), true)
                .unwrap_or_else(|e| panic!("{}: {e}: {text}", op.word()));
            assert_eq!(back.payload, sent.payload, "{}", op.word());
        }
    }
}

#[test]
fn a_64_bit_offset_is_a_string_and_a_path_is_base64() {
    let text = call(1, FilesOp::Read { path: vec![0xff], offset: u64::MAX, max_bytes: 4 }).to_json();
    assert!(text.contains("\"offset\":\"18446744073709551615\""), "{text}");
    assert!(text.contains("\"path\":\"/w==\""), "{text}");
    assert!(text.contains("\"scope\":\"FILES_SCOPE_WORK\""), "{text}");
}

// An enum number no name has is written as the number, as protojson writes it, so the JSON
// sent says what the request's digest covers (finding rust-client-13): it once became
// UNSPECIFIED, a different request from the one digested. validate refuses such a call
// before sending; the writer still never changes it.
#[test]
fn an_enum_number_without_a_name_is_written_as_the_number() {
    let sent = call(9, FilesOp::Write { path: b"a".to_vec(), content: vec![], mode: 7, make_parents: false });
    assert!(validate::request(&sent).is_err(), "validate refuses it before sending");
    let text = sent.to_json();
    assert!(text.contains("\"scope\":9") && text.contains("\"mode\":7"), "{text}");
    let back = Request::from_json(&json::parse(&text).unwrap(), true).unwrap_or_else(|e| panic!("{e}: {text}"));
    assert_eq!(back.payload, sent.payload);
}

#[test]
fn a_call_the_protocol_would_refuse_is_refused_before_sending() {
    let ok = FilesOp::Stat { path: b"a".to_vec() };
    for (scope, op) in [
        (0, ok.clone()),
        (3, ok.clone()),
        (1, FilesOp::None),
        (1, FilesOp::Write { path: b"a".to_vec(), content: vec![], mode: 0, make_parents: false }),
        (1, FilesOp::Write { path: b"a".to_vec(), content: vec![], mode: 4, make_parents: false }),
        // Join takes replace and create_only, not append.
        (
            1,
            FilesOp::Join {
                path: b"a".to_vec(),
                pieces: vec![b"p".to_vec()],
                mode: 3,
                make_parents: false,
                sha256: vec![0; 32],
            },
        ),
        (1, FilesOp::Join { path: b"a".to_vec(), pieces: vec![], mode: 1, make_parents: false, sha256: vec![0; 32] }),
        (
            1,
            FilesOp::Join {
                path: b"a".to_vec(),
                pieces: vec![b"p".to_vec(); 513],
                mode: 1,
                make_parents: false,
                sha256: vec![0; 32],
            },
        ),
        (
            1,
            FilesOp::Join {
                path: b"a".to_vec(),
                pieces: vec![b"p".to_vec()],
                mode: 1,
                make_parents: false,
                sha256: vec![0; 31],
            },
        ),
    ] {
        assert!(validate::request(&call(scope, op.clone())).is_err(), "scope {scope}, {op:?}");
    }
    let most = FilesOp::Join {
        path: b"a".to_vec(),
        pieces: vec![b"p".to_vec(); 512],
        mode: 1,
        make_parents: false,
        sha256: vec![0; 32],
    };
    assert_eq!(validate::request(&call(1, most)), Ok(()));
}
