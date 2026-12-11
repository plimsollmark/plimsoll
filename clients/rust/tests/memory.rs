// What one large answer can cost (review finding 4): the duplicate-key check grows as
// n log n, not n squared, and the values one answer may hold are capped, so its memory is
// bounded by that cap rather than by its size alone. One test per file keeps the process's
// peak memory this test's own.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use plimsoll_client::json::{self, MAX_VALUES};

/// The process's peak resident memory, in KiB (Linux: `VmHWM` in /proc/self/status).
fn peak_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn a_large_answer_costs_bounded_time_and_memory() {
    // A list of zeros past the cap, as large as the 32 MiB answer limit allows (16 million
    // values): refused at the cap. Read first, so the peak it raises is its own.
    let zeros = "[".to_owned() + &"0,".repeat(16 << 20) + "0]";
    let before = peak_kib();
    let started = Instant::now();
    let e = json::parse(&zeros).expect_err("more values than an answer may hold");
    let zeros_took = started.elapsed();
    assert!(e.what.contains("more values"), "{e}");
    let grew = peak_kib().saturating_sub(before);
    drop(zeros);
    // About 32 bytes a value and a list that doubles as it grows: 2^21 values stay under
    // 200 MiB (the review measured 260 MB for an 8 MB list, before the cap).
    assert!(grew < 200 * 1024, "the peak grew {grew} KiB");
    // Just under the cap is read.
    let at_cap = "[".to_owned() + &"0,".repeat(MAX_VALUES - 2) + "0]";
    assert!(json::parse(&at_cap).is_ok(), "an answer at the cap was refused");
    drop(at_cap);

    // A million distinct keys in one object: the old check compared each key with every
    // key before it (40,000 keys took 1.66 s, so a million would take about 17 minutes).
    let mut s = String::with_capacity(16 << 20);
    s.push('{');
    for i in 0..1_000_000 {
        if i > 0 {
            s.push(',');
        }
        write!(s, "\"k{i}\":0").unwrap();
    }
    s.push('}');
    let started = Instant::now();
    let v = json::parse(&s).expect("a million distinct keys");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(1), "a million keys took {took:?}");
    drop(v);
    // The same keys with one repeated at the end: still found, by the sort.
    let dup = s.replacen('}', ",\"k7\":1}", 1);
    assert!(json::parse(&dup).unwrap_err().what.contains("twice"));
    eprintln!(
        "{} zeros refused at the cap of {MAX_VALUES} in {zeros_took:?}, the peak grew {} MiB; a million keys read in {took:?}",
        16 << 20,
        grew / 1024
    );
}
