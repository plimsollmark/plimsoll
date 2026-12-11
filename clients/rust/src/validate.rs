//! The checks a request must pass before it is sent: a port of the Go package `sandbox`'s
//! `ValidateRequest`, `ValidateCellRequest` and `ValidateProjectRequest`, which the Go
//! client runs before every call (and the Python client ports as `_validate.py`). The daemon
//! makes the same checks and refuses such a request, marked not dispatched, so nothing would
//! run either way; refusing it here sends nothing at all, the token and the code included.
//!
//! Each check is Go's, in Go's order, with Go's words (less its `invalid sandbox request: `
//! prefix): `tests/limits.rs` holds every one to what Go's own code says of the same request,
//! input by input, from the table `testdata/limits.go` writes. Go's UTF-8 rules need no code
//! here, since a Rust `String` is always UTF-8.
//!
//! The limits come from the generated table ([`crate::tables`]), so a limit changed in Go
//! changes here with the next `make generate`.

use std::collections::HashSet;

use crate::tables::{
    FLOORS, LANGUAGES, MAX_CODE_BYTES, MAX_FILE_JOIN_PIECES, MAX_PROJECT_ARTIFACTS, MAX_PROJECT_BYTES,
    MAX_PROJECT_FILES, MAX_PROJECT_PATH_BYTES, MAX_PROJECT_STEP_BYTES, MAX_PROJECT_STEPS,
};
use crate::wire::{File, FilesOp, FilesRun, Payload, Request};

/// Refuses a request the daemon would refuse before running it, with what Go says of it.
/// A module run and a request with no payload are refused too, since this client sends
/// neither.
pub fn request(req: &Request) -> Result<(), String> {
    match &req.payload {
        Payload::JavaScript { code: c, .. } => {
            floor(&req.minimum_isolation)?;
            code(c)
        }
        Payload::Cell { language, code: c, files: f } => {
            floor(&req.minimum_isolation)?;
            if !LANGUAGES.contains(&language.as_str()) {
                return Err(format!("unknown cell language {language:?} (want javascript or python)"));
            }
            code(c)?;
            files(f)
        }
        Payload::Project { files: f, steps, artifacts, .. } => {
            floor(&req.minimum_isolation)?;
            project(f, steps, artifacts)
        }
        Payload::Module { .. } => Err("this client does not send module runs".into()),
        Payload::Files(f) => {
            floor(&req.minimum_isolation)?;
            files_run(f)
        }
        Payload::None => Err("the request has no payload".into()),
    }
}

/// A file call as this client holds it to before sending: a scope, a write or join mode the
/// protocol names, a join of 1 to `MAX_FILE_JOIN_PIECES` pieces and a 32-byte digest. The numbers
/// are typed, so their ranges need no check; the daemon checks the paths themselves (their
/// scope, their parts, their length).
fn files_run(f: &FilesRun) -> Result<(), String> {
    if !(1..=2).contains(&f.scope) {
        return Err("the file call's scope is work or sandbox".into());
    }
    match &f.op {
        FilesOp::None => Err("the file call names no operation".into()),
        FilesOp::Write { mode, .. } if !(1..=3).contains(mode) => {
            Err("the file call's write mode is replace, create_only or append".into())
        }
        FilesOp::Join { mode, pieces, sha256, .. } => {
            if !(1..=2).contains(mode) {
                return Err("the file call's join mode is replace or create_only".into());
            }
            if !(1..=MAX_FILE_JOIN_PIECES).contains(&pieces.len()) {
                return Err(format!("the file call's pieces are 1 to {MAX_FILE_JOIN_PIECES} paths"));
            }
            if sha256.len() != 32 {
                return Err("the file call's sha256 is the 32 bytes of a SHA-256".into());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `validateMinimumIsolation`: no floor, or a tier other than none.
fn floor(minimum: &str) -> Result<(), String> {
    if minimum.is_empty() || FLOORS.contains(&minimum) {
        return Ok(());
    }
    Err("minimum isolation must be process, container, kernel, or vm".into())
}

/// A snippet's or a cell's code: present, no NUL byte, at most `MAX_CODE_BYTES`.
fn code(c: &str) -> Result<(), String> {
    if c.is_empty() {
        return Err("code is required".into());
    }
    if c.contains('\0') {
        return Err("code must be valid UTF-8 without NUL bytes".into());
    }
    if c.len() > MAX_CODE_BYTES {
        return Err(format!("code exceeds {MAX_CODE_BYTES} bytes"));
    }
    Ok(())
}

/// `validateFiles`: the files a project or a cell writes into the work directory.
fn files(files: &[File]) -> Result<(), String> {
    if files.len() > MAX_PROJECT_FILES {
        return Err(format!("too many files (max {MAX_PROJECT_FILES})"));
    }
    let mut total = 0usize;
    let mut seen = HashSet::with_capacity(files.len());
    for f in files {
        path("file", &f.path)?;
        if !seen.insert(f.path.as_str()) {
            return Err(format!("duplicate file path {:?}", f.path));
        }
        if f.content.len() > MAX_PROJECT_BYTES - total {
            return Err(format!("files exceed {MAX_PROJECT_BYTES} bytes"));
        }
        total += f.content.len();
    }
    Ok(())
}

/// `validateProjectRequest`, after the floor: the steps, the files, the artifacts.
fn project(f: &[File], steps: &[String], artifacts: &[String]) -> Result<(), String> {
    if steps.is_empty() {
        return Err("at least one step is required".into());
    }
    if steps.len() > MAX_PROJECT_STEPS {
        return Err(format!("too many steps (max {MAX_PROJECT_STEPS})"));
    }
    for (i, step) in steps.iter().enumerate() {
        if step.contains('\0') {
            return Err(format!("step {i} must be valid UTF-8 without NUL bytes"));
        }
        if step.len() > MAX_PROJECT_STEP_BYTES {
            return Err(format!("step {i} exceeds {MAX_PROJECT_STEP_BYTES} bytes"));
        }
    }
    files(f)?;
    if artifacts.len() > MAX_PROJECT_ARTIFACTS {
        return Err(format!("too many artifacts (max {MAX_PROJECT_ARTIFACTS})"));
    }
    let mut seen = HashSet::with_capacity(artifacts.len());
    for a in artifacts {
        path("artifact", a)?;
        if !seen.insert(a.as_str()) {
            return Err(format!("duplicate artifact path {a:?}"));
        }
    }
    Ok(())
}

/// `validateProjectPath`: at most `MAX_PROJECT_PATH_BYTES`, then relative and already
/// clean (Go's `path.Clean(name) == name`, not `.`, not absolute, not escaping, which is
/// every segment present and neither `.` nor `..`), with no control character (Go's
/// `unicode.IsControl`: U+0000 to U+001F and U+007F to U+009F) and no backslash.
fn path(kind: &str, name: &str) -> Result<(), String> {
    if name.len() > MAX_PROJECT_PATH_BYTES {
        return Err(format!("{kind} path exceeds {MAX_PROJECT_PATH_BYTES} bytes"));
    }
    let unclean = name.is_empty() || name.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..");
    let control = name.chars().any(|c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}'));
    if unclean || control || name.contains('\\') {
        return Err(format!("unsafe {kind} path {name:?}"));
    }
    Ok(())
}
