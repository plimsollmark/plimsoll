// What the published package says about itself, held to the facts it names: the README states
// what a tier and a record are not, its examples compile, its dependency lines name the release
// line, it says where the suite runs, docs.rs documents every feature, and a release's version
// passes the dependency check (review findings rust-client-2, -7, -8, -9, -10 and -14).

use std::path::{Path, PathBuf};
use std::process::Command;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(crate_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Text with every run of white space made one space, so a sentence wrapped anywhere matches.
fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The README's Rust code blocks (fenced as rust), in order.
fn rust_blocks(readme: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut block: Option<Vec<&str>> = None;
    for line in readme.lines() {
        if let Some(lines) = block.as_mut() {
            if line.trim() == "```" {
                out.push(lines.join("\n"));
                block = None;
            } else {
                lines.push(line);
            }
        } else if line.trim_start().starts_with("```rust") {
            block = Some(Vec::new());
        }
    }
    assert!(block.is_none(), "a ```rust block in the README is never closed");
    out
}

/// The version a README dependency line names: `plimsoll-client = "X"` or `{ version = "X", ... }`.
fn named_version(line: &str) -> Option<&str> {
    let rest = &line[line.find("plimsoll-client = ")? + "plimsoll-client = ".len()..];
    let rest = if let Some(r) = rest.strip_prefix('"') {
        r
    } else {
        let at = rest.find("version = \"")?;
        &rest[at + "version = \"".len()..]
    };
    rest.split('"').next()
}

/// The `version = "..."` line of Cargo.toml's [package] table.
fn package_version(toml: &str) -> &str {
    toml.lines().find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"')).expect("Cargo.toml states no version")
}

// Finding rust-client-2: AGENTS.md requires every surface that advertises a tier to say what it
// is not, and the record's limits go with it, before the README says anything else.
#[test]
fn the_readme_says_what_a_tier_and_a_record_are_not() {
    let readme = squash(&read("README.md"));
    let opening = &readme[..readme.find("## Quick start").expect("the README has a quick start")];
    for must in [
        "it is never runtime attestation",
        "The run record is the daemon's own statement, unsigned.",
        "It does not catch a daemon that lies consistently",
    ] {
        assert!(opening.contains(must), "the README's opening does not say: {must}");
    }
    assert!(!readme.to_lowercase().contains("vouch"), "the README says the record vouches for something");
}

// Finding rust-client-10: every example the README shows is compiled, here, as written there.
#[test]
fn every_readme_example_is_compiled_in_this_file() {
    let lines = |text: &str| -> Vec<String> { text.lines().map(squash).filter(|l| !l.is_empty()).collect() };
    let here = lines(include_str!("package.rs"));
    let blocks = rust_blocks(&read("README.md"));
    assert!(!blocks.is_empty(), "the README shows no Rust example");
    for block in &blocks {
        let want = lines(block);
        let found = here.windows(want.len()).any(|w| w == want.as_slice());
        assert!(found, "this README example is not compiled in tests/package.rs:\n{block}");
    }
}

// Findings rust-client-14 and -10: each dependency line names a version Cargo accepts, the line
// docs/releasing.md says the README carries, and the crate's own version's major and minor.
#[test]
fn the_dependency_lines_name_the_release_line() {
    let readme = read("README.md");
    let lines: Vec<&str> = readme.lines().filter(|l| l.contains("plimsoll-client =")).collect();
    assert!(lines.len() >= 2, "the README's dependency lines: {lines:?}");
    let releasing = std::fs::read_to_string(crate_dir().join("../../docs/releasing.md")).unwrap();
    let key = "(`version = \"";
    let at = releasing.find(key).expect("docs/releasing.md names the README's release line") + key.len();
    let release_line = releasing[at..].split('"').next().unwrap();
    for line in &lines {
        let named = named_version(line).unwrap_or_else(|| panic!("a dependency line names no version: {line}"));
        assert_eq!(named, release_line, "{line}");
    }
    let version = package_version(&read("Cargo.toml")).to_string();
    let major_minor: Vec<&str> = version.split('.').take(2).collect();
    assert_eq!(major_minor.join("."), release_line, "Cargo.toml's version is {version}");
}

// Finding rust-client-9: the README says the suite runs in CI, and the workflow runs it.
#[test]
fn the_readme_says_where_the_suite_runs() {
    let audit = std::fs::read_to_string(crate_dir().join("../../.github/workflows/audit.yml")).unwrap();
    assert!(audit.contains("make rust-suite"), "audit.yml runs no make rust-suite");
    let readme = squash(&read("README.md"));
    assert!(
        readme.contains("`make rust-suite`, from a checkout of the repository, runs in CI as the `rust` job"),
        "the README does not say make rust-suite runs in CI"
    );
    // The memory figure is the one tests/shape_memory.rs holds every shape of answer to.
    assert!(readme.contains("near 150 MB beyond its own bytes"), "the README's memory figure");
    assert!(
        read("tests/shape_memory.rs").contains("STATED: u64 = 150 "),
        "tests/shape_memory.rs's limit moved; restate the README's figure"
    );
}

// Finding rust-client-8: docs.rs documents every feature the code is built with, so the https
// part of the API (the `tls` module, `Client::with_root_certificate_file`) is on its page.
#[test]
fn docs_rs_documents_every_feature() {
    let toml = read("Cargo.toml");
    let table = &toml[toml.find("[package.metadata.docs.rs]").expect("Cargo.toml has no docs.rs table")..];
    let features = table.lines().find(|l| l.starts_with("features = ")).expect("the docs.rs table names no features");
    let mut names = Vec::new();
    let mut dirs = vec![crate_dir().join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for (at, _) in text.match_indices("feature = \"") {
                    let name = text[at + "feature = \"".len()..].split('"').next().unwrap().to_string();
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
        }
    }
    assert!(names.iter().any(|n| n == "tls"), "no code is built with the tls feature: {names:?}");
    for name in &names {
        assert!(features.contains(&format!("\"{name}\"")), "docs.rs builds without the {name} feature: {features}");
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let dest = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_dir(&path, &dest);
        } else {
            std::fs::copy(&path, &dest).unwrap();
        }
    }
}

// Finding rust-client-7: a release sets the version and runs `cargo update --offline -w`
// (docs/releasing.md, "The Rust crate"), and nothing else; the dependency check of
// `make rust-suite` passes on that, and fails when the lock still names the old version.
// The next release is the crate's own version with the minor number raised, so the test
// keeps meaning something after each release moves the version.
#[test]
fn a_release_version_passes_the_dependency_check() {
    let here = crate_dir();
    let dir = std::env::temp_dir().join(format!("plimsoll-client-release-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for file in ["Cargo.lock", "README.md", "LICENSE", "check-deps.sh", "rust-toolchain.toml"] {
        std::fs::copy(here.join(file), dir.join(file)).unwrap();
    }
    copy_dir(&here.join("src"), &dir.join("src"));
    copy_dir(&here.join("tests"), &dir.join("tests"));
    let toml = read("Cargo.toml");
    let current = package_version(&toml);
    let mut parts = current.split('.').map(|p| p.parse::<u64>().expect("a numeric version"));
    let (major, minor) = (parts.next().unwrap(), parts.next().expect("a minor number"));
    let next = format!("{major}.{}.0", minor + 1);
    let old = format!("version = \"{current}\"");
    std::fs::write(dir.join("Cargo.toml"), toml.replacen(&old, &format!("version = \"{next}\""), 1)).unwrap();

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let check = || {
        Command::new("bash")
            .arg(dir.join("check-deps.sh"))
            .env("CARGO", &cargo)
            .env("CHECK_DEPS_TREE_ONLY", "1")
            .output()
            .unwrap()
    };
    let stale = check();
    assert!(!stale.status.success(), "the check passed on a lock that names the old version");

    let offline = std::env::var("RUST_OFFLINE").unwrap_or_else(|_| "--offline".into());
    let mut update = Command::new(&cargo);
    update.current_dir(&dir).arg("update");
    if !offline.is_empty() {
        update.arg(&offline);
    }
    let updated = update.arg("-w").output().unwrap();
    assert!(updated.status.success(), "cargo update -w: {}", String::from_utf8_lossy(&updated.stderr));

    let got = check();
    let out = String::from_utf8_lossy(&got.stdout);
    assert!(got.status.success(), "{out}{}", String::from_utf8_lossy(&got.stderr));
    assert!(out.contains(&format!("plimsoll-client v{next}")), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}

// The README's examples, as written there (every_readme_example_is_compiled_in_this_file checks
// that they are); compiled, never run, since each needs a daemon.

#[rustfmt::skip] // kept as the README writes it
#[allow(dead_code, unused_variables, clippy::needless_pass_by_value)]
fn quick_start(token: String) -> Result<(), Box<dyn std::error::Error>> {
    use plimsoll_client::client::Client;
    use plimsoll_client::wire::{Payload, Request};

    let client = Client::new("http://127.0.0.1:8746")?.with_token(&token)?;
    let req = Request {
        payload: Payload::JavaScript { code: "console.log(1 + 1)".into(), grant_profile: String::new() },
        minimum_isolation: "process".into(),
        ..Request::default()
    };
    let checked = client.run(&req)?; // returned only once the record matches the request and the answer
    println!("{} at {}", checked.record().provider, checked.record().isolation);
    Ok(())
}

#[rustfmt::skip] // kept as the README writes it
#[allow(dead_code, unused_variables, clippy::needless_pass_by_value)]
fn sessions(token: String) -> Result<(), Box<dyn std::error::Error>> {
    use plimsoll_client::client::Client;
    use plimsoll_client::session::OpenOptions;

    let client = Client::new("http://127.0.0.1:8746")?.with_token(&token)?.with_daemon_name("local")?;
    let mut s = client.open_session(&OpenOptions { minimum_isolation: "container".into(), ..OpenOptions::default() })?;
    s.run_cell("python", "x = 41")?;
    let answer = s.run_cell("python", "x + 1")?; // answer.record() is checked and chained
    let summary = s.close()?; // the daemon's count equals the chain
    Ok(())
}

#[cfg(feature = "tls")]
#[rustfmt::skip] // kept as the README writes it
#[allow(dead_code, unused_variables, clippy::needless_pass_by_value)]
fn private_authority(token: String) -> Result<(), Box<dyn std::error::Error>> {
    use plimsoll_client::client::Client;
    let client = Client::new("https://plimsoll.internal:8746")?
        .with_root_certificate_file("/etc/plimsoll/ca.pem")? // only for a private authority
        .with_token(&token)?;
    Ok(())
}
