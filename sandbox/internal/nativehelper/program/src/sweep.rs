//! The sweep after every call of a session and the quiesce before a project call: the node
//! programs `SweepScript` and `QuiesceScript` of sandbox/internal/sessionkit/sweep.go, ported
//! line by line so a docker session starts no node for them. The node programs stay for every
//! provider whose image is not plimsoll's, so the rule is written twice; sandbox's
//! TestDockerSweepProgramsAgree and sessionkit's TestSweepProgramsAgreeInANamespace run the same
//! leftover cases against both and require the same exit status.
//!
//!   sweep BUDGET MAX_ENTRIES MEASURE DIRS KEEP...   kill every process not kept, not an
//!                                                  ancestor and not this one, until a scan
//!                                                  finds none; then, with BUDGET above 0 and
//!                                                  MEASURE `statfs`, the bytes in use on each
//!                                                  of DIRS (comma-separated) against BUDGET
//!   quiesce KEEP...                                the same kill loop, nothing measured
//!
//! KEEP is `pid:starttime:cmdline-hex`, as sessionkit.Process.Identity writes it, with `interp:`
//! before a session interpreter's, which is stopped while the loop looks. The verdict is
//! the exit status alone: 0 clean, 10 over the budget, 11 a file system that could not be read
//! (the sweep only), 1 the kill loop gave up (a process it could not read or kill, or past the
//! round bound), 2 a malformed command (a negative BUDGET among them). Stdout is a summary for
//! the log, as node's; nothing parses it, and a write to it that fails changes no verdict. The walk measure (`walk`,
//! OpenShell's shared /tmp) is not ported: docker measures its own size-capped tmpfs mounts by
//! statfs, and with BUDGET above 0 any other MEASURE is a malformed command (2), which a
//! session reads as an unproven sweep and ends on, never as a sweep that measured nothing.
//!
//! The rules of the kill loop, each the node program's (sweep.go's clearFn says why each is):
//!   - a listed process whose stat or command line cannot be read, gone ones among them, is
//!     unresolved, which keeps the loop going: one that left may have started another first;
//!   - so is a scan during whose listing a pid was given out, and the listing is made twice;
//!   - a kernel thread (PF_KTHREAD) is skipped;
//!   - a kept interpreter is stopped before the first scan and goes on at every way out;
//!   - every process not kept is killed whatever its liveness reads, and counts as signalled,
//!     by pid and start time, only once the kill succeeded or the kernel said it was gone (ENOENT
//!     or ESRCH);
//!   - a process is live while any thread under task/ reads other than Z or X, and while its
//!     task list or a thread's stat cannot be read;
//!   - inside the loop, after a kill to it succeeded, a process that lists no threads and reads
//!     Z or X with a thread count of 1 (lone: gVisor's zombie) is dead;
//!   - past 50 rounds and one second the loop gives up.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{CString, OsStr};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

use crate::sys;

const CLEAN: i32 = 0;
const FAILED: i32 = 1;
const USAGE: i32 = 2;
const OVER_BUDGET: i32 = 10;
const UNMEASURABLE: i32 = 11;

/// The kill loop gives up only past both, node's `++rounds>50&&performance.now()-began>1000`.
const MIN_ROUNDS: u32 = 50;
const MIN_TIME: Duration = Duration::from_secs(1);
/// The pause after each round, node's `nap` (Atomics.wait for 0.1 ms).
const NAP: Duration = Duration::from_micros(100);
/// PF_KTHREAD, the kernel's flag for its own threads (include/linux/sched.h), in stat's
/// ninth field; no user process can set it.
const PF_KTHREAD: u64 = 0x0020_0000;

const ENOENT: i32 = 2;
const ESRCH: i32 = 3;

/// What the kill loop did, for the summary.
#[derive(Debug, PartialEq, Eq)]
struct Cleared {
    rounds: u32,
    killed: u64,
}

/// `sweep ARGS`: exits with the verdict.
pub fn sweep_main(args: &[&OsStr]) -> ! {
    non_dumpable("sweep");
    let [budget, max_entries, measure, dirs, keep @ ..] = args else {
        usage("sweep BUDGET MAX_ENTRIES MEASURE DIRS KEEP...");
    };
    let (Some(budget), Some(_)) = (decimal(budget.as_bytes()), decimal(max_entries.as_bytes())) else {
        usage("sweep: BUDGET and MAX_ENTRIES are decimal numbers");
    };
    // node never runs its script with a negative budget (it takes "-1" for an option of its own
    // and exits 9); refused here too, before anything is killed, so an embedder's negative disk
    // budget ends the session rather than read as no budget.
    if budget < 0 {
        usage("sweep: BUDGET is 0 or more");
    }
    let dirs: Vec<&[u8]> = dirs.as_bytes().split(|b| *b == b',').filter(|d| !d.is_empty()).collect();
    // Checked before anything is killed: a sweep that cannot measure what it was asked to is
    // a malformed command, never a clean one.
    let statfs = budget > 0 && measure.as_bytes() == b"statfs";
    if budget > 0 && !statfs {
        usage("sweep: the only MEASURE with a budget is statfs");
    }
    let Some(cleared) = clear(keep, &ancestors()) else { std::process::exit(FAILED) };
    let mut bytes: u64 = 0;
    if statfs {
        for d in &dirs {
            let Ok(path) = CString::new(*d) else { std::process::exit(UNMEASURABLE) };
            match sys::used_bytes(&path) {
                Ok(n) => bytes = bytes.saturating_add(n),
                Err(_) => std::process::exit(UNMEASURABLE),
            }
        }
        if bytes > budget.unsigned_abs() {
            std::process::exit(OVER_BUDGET);
        }
    }
    let line = format!(r#"{{"rounds":{},"killed":{},"bytes":{bytes},"entries":0}}"#, cleared.rounds, cleared.killed);
    log(&line);
    std::process::exit(CLEAN)
}

/// `quiesce KEEP...`: exits 0 when every process but the kept ones (and this one's ancestors)
/// is gone, 1 when the loop gave up.
pub fn quiesce_main(keep: &[&OsStr]) -> ! {
    non_dumpable("quiesce");
    let Some(cleared) = clear(keep, &ancestors()) else { std::process::exit(FAILED) };
    log(&format!(r#"{{"rounds":{},"killed":{}}}"#, cleared.rounds, cleared.killed));
    std::process::exit(CLEAN)
}

/// First, before /proc is read: no other process of the guest's user may read this one's memory
/// or descriptors. Installed readable by root alone, the helper is already non-dumpable from its
/// exec; this call holds wherever it is not (a test's bind-mounted build).
fn non_dumpable(mode: &str) {
    if !sys::set_non_dumpable() {
        let _ = writeln!(io::stderr(), "plimsoll-helper {mode}: cannot set non-dumpable state");
        std::process::exit(FAILED);
    }
}

fn usage(what: &str) -> ! {
    let _ = writeln!(io::stderr(), "usage: plimsoll-helper {what}");
    std::process::exit(USAGE)
}

/// The summary, for the log alone: a failed write changes nothing.
fn log(line: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(line.as_bytes()).and_then(|()| out.flush());
}

/// A decimal integer as node's `+s > 0` needs it: an optional minus, then one or more digits.
/// None for anything else (node would read NaN; plimsoll's own argv never holds one).
fn decimal(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: i64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    Some(if neg { -n } else { n })
}

/// The fields of a stat line after the command name, as node's
/// `st.slice(st.lastIndexOf(")")+2).split(" ")`: from two bytes past the last `)` (from the
/// second byte when there is none), split on each space.
fn fields(stat: &[u8]) -> Vec<&[u8]> {
    let from = stat.iter().rposition(|b| *b == b')').map_or(1, |i| i + 2);
    stat.get(from..).unwrap_or(&[]).split(|b| *b == b' ').collect()
}

/// node's `Number(f[6]) & 0x200000`: the flags field, 0 when absent or not a number.
fn kthread(f: &[&[u8]]) -> bool {
    let flags = f.get(6).and_then(|v| std::str::from_utf8(v).ok()).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    flags & PF_KTHREAD != 0
}

fn gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(ENOENT | ESRCH))
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 15)]);
    }
    out
}

/// The names of a folder's entries, `.` and `..` left out; an error anywhere in the reading is
/// the reading's error, as node's readdirSync throws.
fn names(dir: &str) -> io::Result<Vec<Vec<u8>>> {
    std::fs::read_dir(dir)?.map(|e| e.map(|e| e.file_name().as_bytes().to_vec())).collect()
}

fn proc_path(pid: &[u8], rest: &str) -> String {
    format!("/proc/{}{rest}", String::from_utf8_lossy(pid))
}

/// node's lone(): lists no threads, reads Z or X, and counts exactly one thread. Any failed
/// read is false.
fn lone(d: &[u8]) -> bool {
    match names(&proc_path(d, "/task")) {
        Ok(t) if t.is_empty() => {}
        _ => return false,
    }
    let Ok(st) = std::fs::read(proc_path(d, "/stat")) else { return false };
    let f = fields(&st);
    matches!(f.first(), Some(&(b"Z" | b"X"))) && f.get(17) == Some(&&b"1"[..])
}

/// node's live(): any thread under task/ that reads other than Z or X, and any failed read, is
/// live; so is a process that lists no threads.
fn live(d: &[u8]) -> bool {
    let Ok(tasks) = names(&proc_path(d, "/task")) else { return true };
    if tasks.is_empty() {
        return true;
    }
    for t in &tasks {
        let Ok(st) = std::fs::read(proc_path(d, &format!("/task/{}/stat", String::from_utf8_lossy(t)))) else {
            return true;
        };
        let f = fields(&st);
        if !matches!(f.first(), Some(&(b"Z" | b"X"))) {
            return true;
        }
    }
    false
}

/// node's ancestors(): this process and each parent up the chain of stat's ppid field, until
/// a stat cannot be read, the field is empty or 0, or a pid repeats.
fn ancestors() -> HashSet<Vec<u8>> {
    let me = std::process::id().to_string().into_bytes();
    let mut up = HashSet::from([me.clone()]);
    let mut p = me;
    while let Ok(st) = std::fs::read(proc_path(&p, "/stat")) {
        let f = fields(&st);
        let pp = f.get(1).copied().unwrap_or(&[]);
        if pp.is_empty() || pp == b"0" || up.contains(pp) {
            break;
        }
        up.insert(pp.to_vec());
        p = pp.to_vec();
    }
    up
}

/// node's lastPid(): the newest pid given out in this pid namespace, loadavg's last field.
fn last_pid() -> io::Result<Vec<u8>> {
    let l = std::fs::read("/proc/loadavg")?;
    Ok(l.trim_ascii_end().rsplit(|b| *b == b' ').next().unwrap_or(&[]).to_vec())
}

/// node's pids(): every process, listed twice, and whether no pid was given out meanwhile.
fn pids() -> io::Result<(BTreeSet<Vec<u8>>, bool)> {
    let last = last_pid()?;
    let mut all = names("/proc")?;
    all.extend(names("/proc")?);
    let still = last_pid()? == last;
    Ok((all.into_iter().filter(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit)).collect(), still))
}

/// The kept interpreters, stopped from `new` until this is dropped: node's clear, whose
/// `finally` lets them go on. A panic aborts this program instead, as a kill would end it: the
/// session reads a status that is no verdict and ends, its stopped interpreter with it.
struct Stopped<'a>(Vec<&'a [u8]>);

impl<'a> Stopped<'a> {
    fn new(interps: Vec<&'a [u8]>) -> Self {
        let s = Self(interps);
        s.each(sys::SIGSTOP);
        s
    }

    /// Signals each by its identity, so a process that took its pid gets nothing. A failed
    /// signal is no failure: the scans decide, whether it stopped or not.
    fn each(&self, sig: i32) {
        for id in &self.0 {
            let d = id.split(|b| *b == b':').next().unwrap_or(&[]);
            let Some(pid) = std::str::from_utf8(d).ok().and_then(|s| s.parse().ok()) else { continue };
            let (Ok(st), Ok(cmd)) = (std::fs::read(proc_path(d, "/stat")), std::fs::read(proc_path(d, "/cmdline")))
            else {
                continue;
            };
            if [d, fields(&st).get(19).copied().unwrap_or(&[]), &hex(&cmd)[..]].join(&b':') == **id {
                let _ = sys::send_signal(pid, sig);
            }
        }
    }
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        self.each(sys::SIGCONT);
    }
}

/// node's clear(list, up): clearing with the interpreters among `keep` stopped.
fn clear(keep: &[&OsStr], up: &HashSet<Vec<u8>>) -> Option<Cleared> {
    let interps: Vec<&[u8]> = keep.iter().filter_map(|k| k.as_bytes().strip_prefix(b"interp:")).collect();
    let keep = keep.iter().map(|k| k.as_bytes()).map(|k| k.strip_prefix(b"interp:").unwrap_or(k)).collect();
    let _stopped = Stopped::new(interps);
    clearing(&keep, up)
}

/// node's clearing(keep, up): None when it gave up.
fn clearing(keep: &HashSet<&[u8]>, up: &HashSet<Vec<u8>>) -> Option<Cleared> {
    let mut hit: HashSet<Vec<u8>> = HashSet::new();
    let (mut rounds, mut killed) = (0u32, 0u64);
    let began = Instant::now();
    loop {
        let mut doomed: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        // A /proc that cannot be listed is a failure, as node's readdirSync throwing is.
        let Ok((listed, still)) = pids() else { return None };
        let mut unresolved = u64::from(!still);
        for d in listed {
            if up.contains(&d) {
                continue;
            }
            let Ok(st) = std::fs::read(proc_path(&d, "/stat")) else {
                unresolved += 1;
                continue;
            };
            let f = fields(&st);
            if kthread(&f) {
                continue;
            }
            let Ok(cmd) = std::fs::read(proc_path(&d, "/cmdline")).map(|c| hex(&c)) else {
                unresolved += 1;
                continue;
            };
            // node's `d+":"+f[19]`, where a missing field reads "undefined".
            let mut id = d.clone();
            id.push(b':');
            id.extend_from_slice(f.get(19).copied().unwrap_or(b"undefined"));
            let mut full = id.clone();
            full.push(b':');
            full.extend_from_slice(&cmd);
            if keep.contains(&full[..]) {
                continue;
            }
            if !hit.contains(&id) || (live(&d) && !lone(&d)) {
                unresolved += 1;
            }
            doomed.push((d, id));
        }
        if unresolved == 0 {
            return Some(Cleared { rounds, killed });
        }
        rounds += 1;
        if rounds > MIN_ROUNDS && began.elapsed() > MIN_TIME {
            return None;
        }
        for (d, id) in doomed {
            // A pid that does not parse is a kill that failed for another reason than gone.
            let sent = std::str::from_utf8(&d)
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .ok_or_else(|| io::Error::from_raw_os_error(22))
                .and_then(|pid| sys::send_signal(pid, sys::SIGKILL));
            match sent {
                Ok(()) => {
                    killed += 1;
                    hit.insert(id);
                }
                Err(e) if gone(&e) => {
                    hit.insert(id);
                }
                Err(_) => {}
            }
        }
        std::thread::sleep(NAP);
    }
}

#[cfg(test)]
mod tests {
    use super::{decimal, fields, hex, kthread};

    #[test]
    fn fields_start_after_the_last_parenthesis() {
        let st = b"42 (x) Z 1 1 () S 7 8 9";
        assert_eq!(fields(st), vec![&b"S"[..], b"7", b"8", b"9"]);
        // No parenthesis: node's slice(-1 + 2) is from the second byte.
        assert_eq!(fields(b"abc d"), vec![&b"bc"[..], b"d"]);
        // A parenthesis at the end: nothing after it, one empty field, as node's split.
        assert_eq!(fields(b"1 (x)"), vec![&b""[..]]);
    }

    #[test]
    fn a_kernel_thread_is_told_by_its_flag() {
        let mut f: Vec<&[u8]> = vec![b"S", b"2", b"0", b"0", b"0", b"-1"];
        let flags = (0x0020_0040u64).to_string();
        f.push(flags.as_bytes());
        assert!(kthread(&f));
        let user = (0x0040_0100u64).to_string();
        f[6] = user.as_bytes();
        assert!(!kthread(&f));
        assert!(!kthread(&f[..6]));
        f[6] = b"x";
        assert!(!kthread(&f));
    }

    #[test]
    fn numbers_are_decimal_with_an_optional_minus() {
        assert_eq!(decimal(b"0"), Some(0));
        assert_eq!(decimal(b"8388608"), Some(8_388_608));
        assert_eq!(decimal(b"-1"), Some(-1));
        for bad in [&b""[..], b"-", b"+1", b"1e3", b" 1", b"0x10", b"99999999999999999999"] {
            assert_eq!(decimal(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn hex_is_lowercase_byte_by_byte() {
        assert_eq!(
            hex(b"sleep\x00600\x00\xff"),
            b"736c65657000363030 00ff".iter().copied().filter(|b| *b != b' ').collect::<Vec<_>>()
        );
    }
}
