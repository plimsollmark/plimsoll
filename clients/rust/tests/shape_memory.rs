// What an answer of many small objects and lists can cost (finding hunt-security-139): each
// one starts with room for four, so an answer of nothing else takes several times what its
// values do, and an object, the larger, gives that room back.

use std::process::Command;

use plimsoll_client::answer::error_from_wire;
use plimsoll_client::json::{self, MAX_VALUES};

/// What the README states, in MB beyond the answer's own bytes, with a tenth more for the
/// allocator.
const STATED: u64 = 150 * 11 / 10;

/// Each shape an answer may repeat, and the values one is (itself, and each inside it).
const SHAPES: [(&str, usize); 14] = [
    ("null", 1),
    ("0", 1),
    (r#""a""#, 1),
    ("{}", 1),
    (r#"{"a":0}"#, 2),
    ("[0]", 2),
    (r#"{"a":{"a":{"a":0}}}"#, 4),
    ("[[[0]]]", 4),
    ("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]", 51),
    (r#"{"a":[[0]]}"#, 4),
    (r#"{"type":"a","value":"AA"}"#, 3),
    (r#"{"type":"aaaaaaaaa","value":"AAAA"}"#, 3),
    (r#"{"type":"plimsoll.v1.NotDispatched","value":"CAE"}"#, 3),
    (r#"{"a":0,"b":0,"c":0,"d":0,"e":0}"#, 6),
];

/// Names the shape one process measures, and how it is read.
const SHAPE: &str = "PLIMSOLL_TEST_SHAPE";

/// A line of the process's memory, in MB: `VmRSS:` is what is resident now, `VmHWM:` its peak.
fn memory(line: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(line)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() * 1024 / 1_000_000
}

/// Each shape is read in a process of its own: memory one shape freed stays with the process,
/// and would hide what the next one takes.
#[test]
fn an_answer_of_small_objects_and_lists_costs_what_the_readme_states() {
    if let Ok(shape) = std::env::var(SHAPE) {
        return measure(&shape);
    }
    let mut worst = 0;
    for i in 0..SHAPES.len() {
        for way in ["read", "error"] {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "an_answer_of_small_objects_and_lists_costs_what_the_readme_states", "--nocapture"])
                .env(SHAPE, format!("{i} {way}"))
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(out.status.success(), "{said}{}", String::from_utf8_lossy(&out.stderr));
            let line =
                said.lines().find_map(|l| l.split_once("grew ")).unwrap_or_else(|| panic!("no figure: {said}")).1;
            let grew: u64 = line.split_once(' ').unwrap().0.parse().unwrap();
            eprintln!("{line}");
            assert!(grew <= STATED, "{line}: over the {STATED} MB allowed");
            worst = worst.max(grew);
        }
    }
    // The figure is not far above what is measured either.
    assert!(worst >= 100, "the worst shape took {worst} MB: restate the README's figure");
}

/// Reads one answer of a shape, as many items as the cap on values allows within the 32 MiB
/// an answer may be, and prints how far the peak grew.
fn measure(shape: &str) {
    let (i, way) = shape.split_once(' ').unwrap();
    let (item, values) = SHAPES[i.parse::<usize>().unwrap()];
    let n = ((MAX_VALUES - 4) / values).min(((32 << 20) - 64) / (item.len() + 1));
    let list = format!("[{}{item}]", format!("{item},").repeat(n - 1));
    let body = format!(r#"{{"code":"internal","details":{list}}}"#);
    drop(list);
    // The peak is set back to what is held now, or the text just freed would hide some growth.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = memory("VmHWM:");
    let held = memory("VmRSS:");
    assert!(before <= held + 2, "the peak starts at {before} MB, with {held} MB held");
    if way == "read" {
        assert!(json::parse(&body).is_ok(), "{item}: refused");
    } else {
        drop(error_from_wire(500, body.as_bytes(), true, None));
    }
    println!("grew {} MB, {way}: {n} of {item}", memory("VmHWM:") - before);
}

/// The largest real answer: one page listing the 200,000 entries a session may hold, four
/// values each.
#[test]
fn a_page_of_every_entry_a_session_may_hold_is_read() {
    let entry = r#"{"path":"Zg==","type":"FILES_TYPE_FILE","size":"1"}"#;
    let list = format!("[{}{entry}]", format!("{entry},").repeat(200_000 - 1));
    let answer =
        format!(r#"{{"files":{{"outcome":"OUTCOME_COMPLETED","list":{{"entries":{list}}}}},"sandbox":"docker"}}"#);
    assert!(json::parse(&answer).is_ok());
}
