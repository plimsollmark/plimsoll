// This crate's constants (src/tables.gen.rs, written by the Go generator internal/wiretables
// with the other clients' tables) against the TypeScript client's copy from the same
// generator (clients/typescript/src/tables.gen.ts). The generator's own Go test fails when
// the committed Rust file is stale; this test makes this crate's suite fail too, since it
// runs no Go: a change in Go regenerates the TypeScript file, and a Rust file left behind
// differs from it.

mod common;

use plimsoll_client::tables;

fn generated() -> String {
    std::fs::read_to_string(common::root().join("clients/typescript/src/tables.gen.ts")).unwrap()
}

/// The text after `export const NAME` up to the statement's end, whitespace squeezed.
fn constant(src: &str, name: &str) -> String {
    let start = src.find(&format!("export const {name}")).unwrap_or_else(|| panic!("no {name} in tables.gen.ts"));
    let rest = &src[start..];
    let eq = rest.find('=').unwrap();
    let end = rest.find(";\n").unwrap();
    rest[eq + 1..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

fn quoted(items: &[&str]) -> String {
    format!("[{}]", items.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", "))
}

#[test]
fn constants_match_the_generated_tables() {
    let src = generated();
    assert_eq!(constant(&src, "PROTOCOL"), tables::PROTOCOL.to_string());
    assert_eq!(constant(&src, "RECORD_VERSION"), tables::RECORD_VERSION.to_string());
    assert_eq!(constant(&src, "REQUEST_ID_HEADER"), format!("\"{}\"", tables::REQUEST_ID_HEADER));
    assert_eq!(constant(&src, "NOT_DISPATCHED_HEADER"), format!("\"{}\"", tables::NOT_DISPATCHED_HEADER));
    assert_eq!(constant(&src, "TIERS"), quoted(&tables::TIERS) + " as const");
    assert_eq!(constant(&src, "REFUSAL_NAMES"), quoted(&tables::REFUSAL_NAMES) + " as const");
    assert_eq!(constant(&src, "SESSION_END_NAMES"), quoted(&tables::SESSION_END_NAMES) + " as const");
    assert_eq!(constant(&src, "UNANSWERED_CODES"), quoted(&tables::UNANSWERED_CODES) + " as const");
    assert_eq!(constant(&src, "MAX_QUALIFICATION_BYTES"), tables::MAX_QUALIFICATION_BYTES.to_string());
    assert_eq!(constant(&src, "MAX_DAEMON_VERSION_BYTES"), tables::MAX_DAEMON_VERSION_BYTES.to_string());
    assert_eq!(constant(&src, "MAX_SOFTWARE_IDENTITIES"), tables::MAX_SOFTWARE_IDENTITIES.to_string());
    assert_eq!(constant(&src, "MAX_SOFTWARE_IDENTITY_BYTES"), tables::MAX_SOFTWARE_IDENTITY_BYTES.to_string());
    assert_eq!(constant(&src, "MAX_RESPONSE_BYTES"), tables::MAX_RESPONSE_BYTES.to_string());
    // The patterns as TypeScript string literals: each backslash doubled.
    let lit = |p: &str| format!("\"{}\"", p.replace('\\', "\\\\"));
    assert_eq!(constant(&src, "DAEMON_VERSION_PATTERN"), lit(tables::DAEMON_VERSION_PATTERN));
    assert_eq!(constant(&src, "INSTANCE_PATTERN"), lit(tables::INSTANCE_PATTERN));
    assert_eq!(constant(&src, "TRACE_ID_PATTERN"), lit(tables::TRACE_ID_PATTERN));
    assert_eq!(constant(&src, "SOFTWARE_IDENTITY_PATTERN"), lit(tables::SOFTWARE_IDENTITY_PATTERN));
    assert_eq!(constant(&src, "DAEMON_NAME_PATTERN"), lit(tables::DAEMON_NAME_PATTERN));
    assert_eq!(constant(&src, "SOFTWARE_RULE_ID_PATTERN"), lit(tables::SOFTWARE_RULE_ID_PATTERN));
    assert_eq!(constant(&src, "STALE_OWNER_TEXT"), format!("\"{}\"", tables::STALE_OWNER_TEXT));
    assert_eq!(constant(&src, "CHECKPOINT_MISMATCH_TEXT"), format!("\"{}\"", tables::CHECKPOINT_MISMATCH_TEXT));
    assert_eq!(constant(&src, "RECOVERING_TEXT"), format!("\"{}\"", tables::RECOVERING_TEXT));
    assert_eq!(constant(&src, "CHECKPOINT_VERSION"), tables::CHECKPOINT_VERSION.to_string());
    assert_eq!(constant(&src, "FLOORS"), quoted(&tables::FLOORS) + " as const");
    let ranges: Vec<String> =
        tables::QUALIFICATION_FORBIDDEN.iter().map(|(lo, hi)| format!("[0x{lo:04X}, 0x{hi:04X}]")).collect();
    assert_eq!(constant(&src, "QUALIFICATION_FORBIDDEN"), format!("[{}]", ranges.join(", ")));
    let outcomes: Vec<String> = tables::OUTCOMES.iter().enumerate().map(|(i, n)| format!("{n}: {i},")).collect();
    assert_eq!(constant(&src, "OUTCOMES"), format!("{{ {} }}", outcomes.join(" ")));
    let layouts: Vec<String> = tables::RECORD_FIELDS.iter().map(|(v, f)| format!("{v}: {},", quoted(f))).collect();
    assert_eq!(constant(&src, "RECORD_FIELDS"), format!("{{ {} }}", layouts.join(" ")));
    // The request limits the checks before sending use (src/validate.rs).
    assert_eq!(constant(&src, "LANGUAGES"), quoted(&tables::LANGUAGES) + " as const");
    for (name, value) in [
        ("MAX_CODE_BYTES", tables::MAX_CODE_BYTES),
        ("MAX_PROJECT_BYTES", tables::MAX_PROJECT_BYTES),
        ("MAX_PROJECT_FILES", tables::MAX_PROJECT_FILES),
        ("MAX_PROJECT_STEPS", tables::MAX_PROJECT_STEPS),
        ("MAX_PROJECT_ARTIFACTS", tables::MAX_PROJECT_ARTIFACTS),
        ("MAX_PROJECT_PATH_BYTES", tables::MAX_PROJECT_PATH_BYTES),
        ("MAX_PROJECT_STEP_BYTES", tables::MAX_PROJECT_STEP_BYTES),
    ] {
        assert_eq!(constant(&src, name), value.to_string(), "{name}");
    }
}

/// The constants are the generator's, not a copy: the file it writes is the one included.
#[test]
fn the_constants_are_written_by_the_generator() {
    let rs = std::fs::read_to_string(common::root().join("clients/rust/src/tables.gen.rs")).unwrap();
    assert!(rs.starts_with("// Code generated by internal/wiretables (make generate). DO NOT EDIT.\n"));
    let lib = std::fs::read_to_string(common::root().join("clients/rust/src/tables.rs")).unwrap();
    assert!(lib.contains("include!(\"tables.gen.rs\");"));
}
