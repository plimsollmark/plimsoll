// Each test file uses its own part of this.
#![allow(dead_code)]

// Shared by the integration tests: the repository's shared test files, read in place.

use std::path::PathBuf;

use plimsoll_client::json::{self, Value};

/// The repository root, two directories above this crate.
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn load(relative: &str) -> Value {
    let path = root().join(relative);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    json::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(Value::as_array).unwrap_or_else(|| panic!("no list {key}"))
}

pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("no text {key}"))
}

/// Every release's frozen vector file, record/testdata/published/*-golden.json, by name.
pub fn published() -> Vec<(String, Value)> {
    let dir = root().join("record/testdata/published");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with("-golden.json"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no published vectors in {}", dir.display());
    names.into_iter().map(|n| (n.clone(), load(&format!("record/testdata/published/{n}")))).collect()
}
