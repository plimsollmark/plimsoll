//! The sweep's refusals of a malformed command, which come before anything is read or killed
//! (so they are safe to run on this machine; the kill loop itself is run only in a namespace or
//! a container of its own: sessionkit's TestSweepProgramsAgreeInANamespace and sandbox's
//! TestDockerSweepProgramsAgree).

use std::process::Command;

const HELPER: &str = env!("CARGO_BIN_EXE_plimsoll-helper");

fn exit(args: &[&str]) -> (Option<i32>, Vec<u8>) {
    let out = Command::new(HELPER).args(args).output().unwrap();
    (out.status.code(), out.stdout)
}

#[test]
fn a_malformed_sweep_is_refused_before_anything_is_killed() {
    for args in [
        &["sweep"][..],
        &["sweep", "0", "200000", "statfs"],
        &["sweep", "x", "200000", "statfs", "/tmp"],
        &["sweep", "1", "2e5", "statfs", "/tmp"],
        // The walk measure is not ported: with a budget it is refused, never skipped.
        &["sweep", "1", "200000", "walk", "/tmp"],
        &["sweep", "1", "200000", "", "/tmp"],
        // A negative budget is refused, never read as no budget (node exits 9 on it).
        &["sweep", "-1", "200000", "statfs", "/tmp"],
        &["sweep", "-1", "200000", "walk", "/tmp"],
    ] {
        assert_eq!(exit(args), (Some(2), Vec::new()), "{args:?}");
    }
}
