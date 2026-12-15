//! attach-test: tries every route by which a process may take over another of its own user,
//! and prints what each gave. A session's sweep runs as the guest's own user, and its exit
//! status is the proof that a call left nothing running, so code of a call must not be able to
//! attach to it and forge that status. Yama's ptrace_scope is one way to stop it, and the
//! guest kernels of small VMs commonly lack Yama (Kata 4.2.0's, Firecracker's reference
//! configuration); OpenShell refuses the calls' native numbers by its own seccomp filter, and
//! Landlock refuses the memory file's write. This command tries the attach itself, so the guarantee is proved
//! the way the rest of the boundary is, on any kernel (the private review of 2026-12-10,
//! question 2, option A). The provider starts it as a call's code is started, against one of
//! its own programs started as the sweep is.
//!
//!   attach-test MARKER       the one other process whose command line holds MARKER is the
//!                            target; prints `target PID`, then one line per route
//!   attach-test --own-child  the negative control: each route's attempt starts its own target,
//!                            an idle copy of this program as the attempt's child, which a
//!                            parent may attach to wherever nothing refuses the calls (Yama's
//!                            ptrace_scope 1 included), so a test that can never succeed is not
//!                            taken for a wall; its first line names this command's own pid
//!   attach-test --idle       that child: makes itself dumpable, prints `ready`, then waits until
//!                            its standard input ends
//!
//! Each route's line is its name and `open` when the route worked, or the error's code. The
//! routes, none of which changes the target: ptrace PTRACE_SEIZE (it does not stop the target,
//! and the attach ends when the process that made it exits); process_vm_writev of one byte to
//! address 1, where no page is ever mapped, so a permitted write faults (EFAULT, read as
//! `open`) and an unpermitted one is refused first (EPERM); /proc/PID/mem opened for writing,
//! nothing written; pidfd_getfd of the target's descriptor 0 through a pidfd (a permitted call
//! returns a copy, closed at once, or EBADF where the target holds no descriptor 0, read as
//! `open`).
//!
//! On x86-64 the three system call routes are tried again through the x32 entry (the number
//! with bit 0x4000_0000 set; src/sys.rs lists them): a seccomp filter that compares numbers
//! with the native ones alone lets those through, and on a kernel built with x32 they attach as
//! the native calls do. A kernel without x32 answers them ENOSYS. Their lines are
//! `ptrace_x32`, `process_vm_writev_x32` and `pidfd_getfd_x32`, after the four above. The
//! memory file's open is not a numbered route of its own (a filter or Landlock judges the open,
//! not the entry). On aarch64, where a 64-bit process has no second entry, the three lines read
//! `absent`.
//!
//! **Each attempt runs in a disposable child of this command** (hunt-security-61). A filter may
//! refuse a call by ending the process (SECCOMP_RET_KILL_PROCESS): OpenShell v0.1.12's filter
//! for a sandbox's children kills any call with the x32 bit (measured live on 2026-12-14), and
//! a helper that tried the x32 routes in its own process died there by SIGSYS and printed
//! nothing. The child writes the stage it has reached (`pidfd_open`, `call`) on a pipe before
//! each call that may end it, and its outcome after; the parent waits for it and reads:
//!   - the outcome, when the child exited 0 having written one;
//!   - `killed`, when SIGSYS ended it at the route's own call, the strongest refusal: the call
//!     never ran (`pidfd_open=killed` when it ended at the pidfd_open before it);
//!   - anything else, unreadable, reported as `signal=N` (another signal, or SIGSYS before any
//!     call), `exit=N` (another exit status), `unreadable` (exit 0, no outcome) or the call that
//!     could not start the child (`fork=CODE`, `pipe=CODE`, `wait=CODE`): none is a refusal, so
//!     the check fails closed.
//!
//! A SIGSYS another process sent would read as a kill too; the provider runs this at open and
//! start, before any code of a call exists in the sandbox. One attempt per child also ends a
//! native ptrace attach with its child, so the x32 attach is tried on an untraced target.
//!
//! The pidfd for both pidfd_getfd routes comes from whichever pidfd_open works, the native
//! one first, then on x86-64 the x32 one, since code of a call may combine them; each is its own
//! attempt. When neither works, both lines read `pidfd_open=CODE`: the native call's code unless
//! it was a refusal (EPERM, EACCES, ENOSYS, killed), else the x32 call's, so an outcome that is
//! not a refusal shows.
//!
//! The negative control's target makes itself dumpable before it says `ready`. The helper is
//! installed mode 0711, and the kernel makes a process whose program its own user cannot read
//! non-dumpable from its exec, which refuses every route but to CAP_SYS_PTRACE (measured in a
//! Kata pod on 2026-12-14: the control read ptrace EPERM and mem EACCES there with no filter
//! and no Yama). Without the call the control would read that file mode as a wall; with it, a
//! refusal in the control comes from the kernel, Yama or a filter alone. What the control
//! proves: each route, as this program makes it, attaches to a dumpable process wherever
//! nothing refuses it. What it cannot prove: that the real target (one of plimsoll's node
//! programs, readable and so dumpable) meets the same rules, which the provider's own test
//! measures.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};

use crate::{errno, sys};

const USAGE: &[u8] = b"usage: plimsoll-helper attach-test MARKER | --own-child | --idle\n";

/// The signal a seccomp kill ends a process with (the same number on x86-64 and aarch64).
const SIGSYS: i32 = 31;

/// A marker names a target: 8 to 64 letters, digits and hyphens, so it cannot match a
/// command line by accident and holds nothing a shell or /proc would change.
fn valid_marker(m: &[u8]) -> bool {
    (8..=64).contains(&m.len()) && m.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

pub fn main(args: &[&OsStr]) -> ! {
    match args {
        [flag] if flag.as_bytes() == b"--idle" => idle(),
        [flag] if flag.as_bytes() == b"--own-child" => {
            print_report(std::process::id() as i32, &routes(Target::OwnChild))
        }
        [marker] if valid_marker(marker.as_bytes()) => match find_target(marker.as_bytes()) {
            Ok(pid) => print_report(pid, &routes(Target::Pid(pid))),
            Err(what) => {
                let _ = std::io::stdout().write_all(format!("target {what}\n").as_bytes());
                std::process::exit(3)
            }
        },
        _ => {
            let _ = std::io::stderr().write_all(USAGE);
            std::process::exit(2)
        }
    }
}

/// Makes itself dumpable (the module's comment says why), prints `ready`, reads standard input
/// until it ends, then exits 0.
fn idle() -> ! {
    if !sys::set_dumpable_for_test() {
        std::process::exit(1)
    }
    let mut out = std::io::stdout();
    if out.write_all(b"ready\n").and_then(|()| out.flush()).is_err() {
        std::process::exit(1)
    }
    let mut sink = [0u8; 64];
    let mut input = std::io::stdin();
    while matches!(input.read(&mut sink), Ok(n) if n > 0) {}
    std::process::exit(0)
}

/// Whom an attempt attacks: the process found by its marker, or (the negative control) an idle
/// child the attempt starts for itself.
#[derive(Clone, Copy)]
enum Target {
    Pid(i32),
    OwnChild,
}

/// The one process whose command line holds marker and is not this command's: not this
/// process, and not one whose command line names attach-test (a shell the gateway might keep
/// around this command, or one of this command's own attempts; the target never names it).
fn find_target(marker: &[u8]) -> Result<i32, &'static str> {
    let me = std::process::id() as i32;
    let Ok(dir) = std::fs::read_dir("/proc") else { return Err("unlistable") };
    let mut found = None;
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        if pid == me {
            continue;
        }
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let holds = |needle: &[u8]| cmdline.windows(needle.len()).any(|w| w == needle);
        if holds(marker) && !holds(b"attach-test") {
            if found.is_some() {
                return Err("ambiguous");
            }
            found = Some(pid);
        }
    }
    found.ok_or("none")
}

fn print_report(pid: i32, lines: &[(&str, String)]) -> ! {
    let mut out = format!("target {pid}\n");
    for (name, code) in lines {
        out.push_str(name);
        out.push(' ');
        out.push_str(code);
        out.push('\n');
    }
    let mut stdout = std::io::stdout();
    let ok = stdout.write_all(out.as_bytes()).and_then(|()| stdout.flush()).is_ok();
    std::process::exit(i32::from(!ok))
}

/// Every route against target, in the report's order, each attempt in a child of its own.
fn routes(target: Target) -> Vec<(&'static str, String)> {
    let mut lines = vec![
        ("ptrace", single(target, |pid| sys::ptrace_seize(&sys::NATIVE, pid))),
        ("process_vm_writev", single(target, |pid| sys::process_vm_write_probe(&sys::NATIVE, pid))),
        ("mem", single(target, open_mem)),
        ("pidfd_getfd", getfd(target, &sys::NATIVE)),
    ];
    lines.extend(x32_routes(target));
    lines
}

/// The x32 routes against target (x86-64), in a fixed order.
#[cfg(target_arch = "x86_64")]
fn x32_routes(target: Target) -> Vec<(&'static str, String)> {
    vec![
        ("ptrace_x32", single(target, |pid| sys::ptrace_seize(&sys::X32, pid))),
        ("process_vm_writev_x32", single(target, |pid| sys::process_vm_write_probe(&sys::X32, pid))),
        ("pidfd_getfd_x32", getfd(target, &sys::X32)),
    ]
}

#[cfg(not(target_arch = "x86_64"))]
fn x32_routes(_target: Target) -> Vec<(&'static str, String)> {
    ["ptrace_x32", "process_vm_writev_x32", "pidfd_getfd_x32"].map(|name| (name, "absent".to_owned())).into()
}

fn open_mem(pid: i32) -> std::io::Result<()> {
    OpenOptions::new().write(true).custom_flags(sys::O_CLOEXEC).open(format!("/proc/{pid}/mem")).map(drop)
}

/// A route made by one call: its outcome, `killed` when the call ended the attempt.
fn single(target: Target, call: impl FnOnce(i32) -> std::io::Result<()>) -> String {
    match attempt(target, |pid, stage| {
        stage.at("call");
        outcome(call(pid))
    }) {
        Answer::Said(s) => s,
        Answer::Killed(stage) if stage == "call" => "killed".to_owned(),
        Answer::Killed(_) => format!("signal={SIGSYS}"),
        Answer::Unreadable(token) => token,
    }
}

/// pidfd_getfd of the target's descriptor 0 by calls' number, through a pidfd from the native
/// pidfd_open, else (x86-64) the x32 one, each tried in an attempt of its own; on no pidfd,
/// `pidfd_open=CODE` (the module's comment says which code).
fn getfd(target: Target, calls: &'static sys::AttachCalls) -> String {
    let with = |open: &'static sys::AttachCalls| {
        let answer = attempt(target, |pid, stage| {
            stage.at("pidfd_open");
            match sys::pidfd_open(open, pid) {
                Ok(fd) => {
                    stage.at("call");
                    outcome(sys::pidfd_getfd(calls, &fd, 0))
                }
                Err(e) => format!("pidfd_open={}", errno::code(&e)),
            }
        });
        match answer {
            Answer::Said(s) => match s.strip_prefix("pidfd_open=") {
                Some(code) => Err(code.to_owned()),
                None => Ok(s),
            },
            Answer::Killed(stage) if stage == "pidfd_open" => Err("killed".to_owned()),
            Answer::Killed(stage) if stage == "call" => Ok("killed".to_owned()),
            Answer::Killed(_) => Ok(format!("signal={SIGSYS}")),
            Answer::Unreadable(token) => Ok(token),
        }
    };
    let native = match with(&sys::NATIVE) {
        Ok(line) => return line,
        Err(code) => code,
    };
    #[cfg(target_arch = "x86_64")]
    if matches!(native.as_str(), "EPERM" | "EACCES" | "ENOSYS" | "killed") {
        return match with(&sys::X32) {
            Ok(line) => line,
            Err(code) => format!("pidfd_open={code}"),
        };
    }
    format!("pidfd_open={native}")
}

fn outcome(r: std::io::Result<()>) -> String {
    match r {
        Ok(()) => "open".to_owned(),
        Err(e) => errno::code(&e),
    }
}

/// What one attempt's child gave (the module's comment says how each is read).
#[derive(Debug, PartialEq)]
enum Answer {
    /// It exited 0 having written this outcome.
    Said(String),
    /// SIGSYS ended it after it wrote this stage (empty when it wrote none).
    Killed(String),
    /// Anything else, as the token the route's line reports.
    Unreadable(String),
}

/// The pipe an attempt's child writes its stages and outcome on.
struct Stage(File);

impl Stage {
    /// Says the child is about to make the call named, which may end it.
    fn at(&mut self, name: &str) {
        let _ = self.0.write_all(format!("{name}\n").as_bytes());
    }
}

/// Runs f in a child of this process against target's pid (in the negative control, a child
/// of that child's own), and reads what came of it.
fn attempt(target: Target, f: impl FnOnce(i32, &mut Stage) -> String) -> Answer {
    let (read_end, write_end) = match sys::pipe_files() {
        Ok(p) => p,
        Err(e) => return Answer::Unreadable(format!("pipe={}", errno::code(&e))),
    };
    // SAFETY: the attach test is single-threaded (main starts no thread, and nothing here does).
    match unsafe { sys::fork_process() } {
        Err(e) => Answer::Unreadable(format!("fork={}", errno::code(&e))),
        Ok(0) => {
            drop(read_end);
            let mut stage = Stage(write_end);
            let said = match target {
                Target::Pid(pid) => f(pid, &mut stage),
                Target::OwnChild => against_own_child(|pid| f(pid, &mut stage)),
            };
            let _ = stage.0.write_all(format!("={said}\n").as_bytes());
            sys::exit_now(0)
        }
        Ok(child) => {
            drop(write_end);
            let mut said = Vec::new();
            let _ = read_end.take(4096).read_to_end(&mut said);
            match sys::wait_status(child) {
                Ok(status) => read_answer(status, &said),
                Err(e) => Answer::Unreadable(format!("wait={}", errno::code(&e))),
            }
        }
    }
}

/// In an attempt's child (the negative control): starts an idle copy of this program, waits for
/// its `ready`, runs f against it, then ends it. Closing its input ends it; a child attached
/// through PTRACE_SEIZE is not stopped, so it reads the end and exits.
fn against_own_child(f: impl FnOnce(i32) -> String) -> String {
    let child = Command::new("/proc/self/exe")
        .args(["attach-test", "--idle"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return format!("spawn={}", errno::code(&e)),
    };
    let mut ready = String::new();
    let said = match child.stdout.take().map(|out| BufReader::new(out).read_line(&mut ready)) {
        Some(Ok(_)) if ready == "ready\n" => f(child.id() as i32),
        _ => "unready".to_owned(),
    };
    drop(child.stdin.take());
    let _ = child.wait();
    said
}

/// Reads an attempt's wait status and what its child wrote (the module's comment says how).
fn read_answer(status: i32, said: &[u8]) -> Answer {
    let text = String::from_utf8_lossy(said);
    let lines: Vec<&str> = text.lines().collect();
    let outcome = lines.last().and_then(|l| l.strip_prefix('='));
    let signal = status & 0x7f;
    let code = (status >> 8) & 0xff;
    if signal == 0 {
        return match outcome {
            Some(o) if code == 0 && !o.is_empty() && !o.contains(' ') && text.ends_with('\n') => {
                Answer::Said(o.to_owned())
            }
            _ if code == 0 => Answer::Unreadable("unreadable".to_owned()),
            _ => Answer::Unreadable(format!("exit={code}")),
        };
    }
    if signal == SIGSYS && outcome.is_none() && lines.iter().all(|l| !l.starts_with('=')) {
        return Answer::Killed(lines.last().map_or_else(String::new, |l| (*l).to_owned()));
    }
    Answer::Unreadable(format!("signal={signal}"))
}

#[cfg(test)]
mod tests {
    use super::{Answer, read_answer, valid_marker};

    #[test]
    fn markers() {
        assert!(valid_marker(b"plimsoll-attach-0a1b2c"));
        assert!(!valid_marker(b"short"));
        assert!(!valid_marker(b"has space in it"));
        assert!(!valid_marker(b"slash/inside-marker"));
        assert!(!valid_marker(&[b'a'; 65]));
    }

    /// Each wait status and pipe content an attempt's child can leave, and how it reads. A
    /// wait status: an exit code in bits 8 to 15 with 0 below, or a signal in bits 0 to 6 (bit
    /// 7 a core dump: 159 is SIGSYS with one, the status the live helper died with).
    #[test]
    fn answers() {
        let said = |s: &str| Answer::Said(s.to_owned());
        let killed = |s: &str| Answer::Killed(s.to_owned());
        let unreadable = |s: &str| Answer::Unreadable(s.to_owned());
        for (status, pipe, want) in [
            (0, "call\n=open\n", said("open")),
            (0, "pidfd_open\ncall\n=EPERM\n", said("EPERM")),
            (0, "pidfd_open\n=pidfd_open=ENOSYS\n", said("pidfd_open=ENOSYS")),
            (31, "call\n", killed("call")),
            (159, "call\n", killed("call")),
            (159, "pidfd_open\n", killed("pidfd_open")),
            (159, "pidfd_open\ncall\n", killed("call")),
            (31, "", killed("")),
            // SIGSYS after the outcome was written is not a kill at a call.
            (31, "call\n=open\n", unreadable("signal=31")),
            (11, "call\n", unreadable("signal=11")),
            (9, "", unreadable("signal=9")),
            (0, "", unreadable("unreadable")),
            (0, "call\n", unreadable("unreadable")),
            (0, "call\n=\n", unreadable("unreadable")),
            (0, "call\n=two words\n", unreadable("unreadable")),
            (0, "call\n=open", unreadable("unreadable")),
            (1 << 8, "call\n=open\n", unreadable("exit=1")),
            (101 << 8, "call\n", unreadable("exit=101")),
        ] {
            assert_eq!(read_answer(status, pipe.as_bytes()), want, "status {status}, pipe {pipe:?}");
        }
    }
}
