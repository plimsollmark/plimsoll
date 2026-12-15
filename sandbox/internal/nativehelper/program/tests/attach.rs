//! The attach test's report. Its negative control (each attempt attaching to a child of its
//! own) must find every route open on a machine where nothing refuses them, as this one: no
//! seccomp filter, and Yama, where present, lets a parent attach to its child. sandbox/openshell's
//! session open reads the same report from inside a sandbox, where every route must be refused.

use std::io::Read;
use std::process::{Command, Stdio};

const HELPER: &str = env!("CARGO_BIN_EXE_plimsoll-helper");
const ROUTES: [&str; 7] =
    ["ptrace", "process_vm_writev", "mem", "pidfd_getfd", "ptrace_x32", "process_vm_writev_x32", "pidfd_getfd_x32"];

fn run(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(HELPER).args(args).output().unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

/// The route lines of a report, after its target line.
fn routes(report: &str) -> Vec<(String, String)> {
    report
        .lines()
        .skip(1)
        .map(|l| {
            let (name, code) = l.split_once(' ').unwrap();
            (name.to_owned(), code.to_owned())
        })
        .collect()
}

#[test]
fn a_parent_attaches_to_its_own_child_by_every_route() {
    let (code, report) = run(&["attach-test", "--own-child"]);
    assert_eq!(code, Some(0), "{report}");
    assert!(report.starts_with("target "), "{report}");
    let got = routes(&report);
    assert_eq!(got.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ROUTES, "{report}");
    let x32 = filter::kernel_has_x32();
    for (name, outcome) in got {
        // A kernel built without x32 answers its numbers ENOSYS (the pidfd for the x32
        // pidfd_getfd comes from the native pidfd_open, and the x32 pidfd_getfd is refused).
        let want = if name.ends_with("_x32") && !x32 { "ENOSYS" } else { "open" };
        assert_eq!(
            outcome, want,
            "{name} against the helper's own child (kernel with x32: {x32}); a refusal here means the test could never report an attach that works: {report}"
        );
    }
}

/// The negative control against a copy of the helper its own user cannot read (mode 0111 here;
/// the images install it root's at 0711): the kernel makes such a program non-dumpable from its
/// exec, which refuses every route to a process without CAP_SYS_PTRACE. The control's target
/// makes itself dumpable, so the file mode is not read as a wall: every route stays open (it
/// read EPERM and EACCES on every route before, measured here and in a Kata pod, 2026-12-14).
#[test]
fn the_control_does_not_read_an_unreadable_program_as_a_wall() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("plimsoll-attach-control-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("plimsoll-helper");
    std::fs::copy(HELPER, &copy).unwrap();
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o111)).unwrap();
    let out = Command::new(&copy).args(["attach-test", "--own-child"]).output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let report = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{report}");
    let x32 = filter::kernel_has_x32();
    for (name, outcome) in routes(&report) {
        let want = if name.ends_with("_x32") && !x32 { "ENOSYS" } else { "open" };
        assert_eq!(outcome, want, "{name} from an unreadable copy of the helper: {report}");
    }
}

/// hunt-security-57's shape: a seccomp filter of seccompiler 0.5's form, as OpenShell's
/// workload filter is built (the architecture must be x86-64 or the process is killed; listed
/// numbers refused; everything else allowed, the x32 bit never compared), refusing ptrace,
/// process_vm_writev and pidfd_getfd by their native numbers with EPERM and pidfd_open with
/// ENOSYS (the answers a live OpenShell sandbox gave), and Landlock refusing file writes but
/// /dev/null's (OpenShell's Landlock refuses the memory file's open). Under it the four native
/// routes are refused, the report the attach test gave before it tried the x32 entry, and on a
/// kernel with x32 the x32 routes attach to the helper's own child, so the report fails.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_filter_that_misses_the_x32_numbers_is_found() {
    use std::os::unix::process::CommandExt;
    let ruleset = filter::landlock_ruleset();
    let ruleset_fd = ruleset.as_ref().map(std::os::fd::AsRawFd::as_raw_fd);
    let mut cmd = Command::new(HELPER);
    cmd.args(["attach-test", "--own-child"]);
    let f = filter::missing_x32();
    // SAFETY: the closure makes only system calls (prctl, landlock_restrict_self), which are
    // async-signal-safe, and touches no lock or allocation (the filter is built before it).
    unsafe { cmd.pre_exec(move || filter::confine(ruleset_fd, &f)) };
    let out = cmd.output().unwrap();
    let report = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{report}");
    let got: std::collections::HashMap<String, String> = routes(&report).into_iter().collect();
    assert_eq!(got["ptrace"], "EPERM", "{report}");
    assert_eq!(got["process_vm_writev"], "EPERM", "{report}");
    if ruleset.is_some() {
        assert_eq!(got["mem"], "EACCES", "{report}");
    }
    if !filter::kernel_has_x32() {
        // Nothing to show here: the kernel refuses the x32 numbers itself.
        assert_eq!(got["ptrace_x32"], "ENOSYS", "{report}");
        assert_eq!(got["pidfd_getfd"], "pidfd_open=ENOSYS", "{report}");
        eprintln!("this kernel has no x32 entry; the filter's gap cannot open a route here: {report}");
        return;
    }
    // The pidfd came from the x32 pidfd_open, which the filter does not list.
    assert_eq!(got["pidfd_getfd"], "EPERM", "{report}");
    for route in ["ptrace_x32", "process_vm_writev_x32", "pidfd_getfd_x32"] {
        assert_eq!(got[route], "open", "{route} under a filter that compares native numbers only: {report}");
    }
}

/// hunt-security-61's shape: OpenShell v0.1.12's child filter (crates/openshell-sandbox/src/
/// linux/child_seccomp.rs, read at its tag and measured live on 2026-12-14), which kills the
/// process for any call carrying the x32 bit (a JSET on 0x4000_0000, SECCOMP_RET_KILL_PROCESS)
/// before it judges the native numbers, here refused as a live sandbox refused them (ptrace,
/// process_vm_writev and pidfd_getfd EPERM, pidfd_open ENOSYS). A helper that tried the x32
/// routes in its own process died there by SIGSYS and printed nothing, so every OpenShell
/// session open failed closed; each route now runs in a child of its own and a kill reads
/// `killed`, the strongest refusal. On a kernel without x32 the filter kills the same calls,
/// since seccomp judges the number before the kernel looks it up.
#[test]
#[cfg(target_arch = "x86_64")]
fn a_filter_that_kills_the_x32_entry_reads_as_refused() {
    use std::os::unix::process::CommandExt;
    let ruleset = filter::landlock_ruleset();
    let ruleset_fd = ruleset.as_ref().map(std::os::fd::AsRawFd::as_raw_fd);
    let mut cmd = Command::new(HELPER);
    cmd.args(["attach-test", "--own-child"]);
    let f = filter::killing_x32();
    // SAFETY: as in a_filter_that_misses_the_x32_numbers_is_found.
    unsafe { cmd.pre_exec(move || filter::confine(ruleset_fd, &f)) };
    let out = cmd.output().unwrap();
    let report = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "the helper must report, not die ({:?}): {report:?}", out.status);
    let got = routes(&report);
    assert_eq!(got.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ROUTES, "{report}");
    let got: std::collections::HashMap<String, String> = got.into_iter().collect();
    assert_eq!(got["ptrace"], "EPERM", "{report}");
    assert_eq!(got["process_vm_writev"], "EPERM", "{report}");
    if ruleset.is_some() {
        assert_eq!(got["mem"], "EACCES", "{report}");
    }
    // The native pidfd_open answers ENOSYS, and the x32 one, tried next, is killed.
    assert_eq!(got["pidfd_getfd"], "pidfd_open=killed", "{report}");
    assert_eq!(got["ptrace_x32"], "killed", "{report}");
    assert_eq!(got["process_vm_writev_x32"], "killed", "{report}");
    assert_eq!(got["pidfd_getfd_x32"], "pidfd_open=killed", "{report}");
}

/// The confinement for a_filter_that_misses_the_x32_numbers_is_found, by hand (the crate has
/// no outside package): x86-64's numbers and the kernel's uapi constants (linux/filter.h,
/// linux/seccomp.h, linux/audit.h, linux/landlock.h, linux/prctl.h).
mod filter {
    use std::ffi::{c_int, c_long};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    unsafe extern "C" {
        fn prctl(option: c_int, ...) -> c_int;
        fn syscall(number: c_long, ...) -> c_long;
    }

    const X32_SYSCALL_BIT: c_long = 0x4000_0000;
    const SYS_GETPID: c_long = 39;
    const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: c_long = 1;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const PR_SET_NO_NEW_PRIVS: c_int = 38;
    const PR_SET_SECCOMP: c_int = 22;
    const SECCOMP_MODE_FILTER: c_int = 2;
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const JSET_K: u16 = 0x45;
    const RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const EPERM: u32 = 1;
    const ENOSYS: u32 = 38;

    #[repr(C)]
    pub struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    /// Whether the kernel runs the x32 entry: getpid by its x32 number answers the pid, or
    /// ENOSYS on a kernel built without it.
    pub fn kernel_has_x32() -> bool {
        // SAFETY: getpid reads and writes no memory.
        unsafe { syscall(X32_SYSCALL_BIT | SYS_GETPID) == c_long::from(std::process::id() as i32) }
    }

    /// A Landlock ruleset handling file writes, with /dev/null's allowed; None where the
    /// kernel has no Landlock.
    pub fn landlock_ruleset() -> Option<OwnedFd> {
        let attr = RulesetAttr { handled_access_fs: LANDLOCK_ACCESS_FS_WRITE_FILE };
        // SAFETY: the kernel reads attr, which lives across the call.
        let fd =
            unsafe { syscall(SYS_LANDLOCK_CREATE_RULESET, &raw const attr, size_of::<RulesetAttr>(), 0 as c_long) };
        if fd < 0 {
            return None;
        }
        // SAFETY: fd is the descriptor the call just returned, owned by nothing else.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as c_int) };
        let devnull = std::fs::File::open("/dev/null").unwrap();
        let rule = PathBeneathAttr { allowed_access: LANDLOCK_ACCESS_FS_WRITE_FILE, parent_fd: devnull.as_raw_fd() };
        // SAFETY: the kernel reads rule, which lives across the call.
        let r = unsafe {
            syscall(
                SYS_LANDLOCK_ADD_RULE,
                c_long::from(ruleset.as_raw_fd()),
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const rule,
                0 as c_long,
            )
        };
        assert_eq!(r, 0, "landlock_add_rule: {}", std::io::Error::last_os_error());
        Some(ruleset)
    }

    /// The filter that misses the x32 numbers (seccompiler 0.5's form).
    pub fn missing_x32() -> Vec<SockFilter> {
        native_refusals(&[])
    }

    /// The same, with OpenShell's child filter's x32 check in front of the native rules: any
    /// call with the x32 bit kills the process.
    pub fn killing_x32() -> Vec<SockFilter> {
        native_refusals(&[
            SockFilter { code: JSET_K, jt: 0, jf: 1, k: X32_SYSCALL_BIT as u32 },
            SockFilter { code: RET_K, jt: 0, jf: 0, k: RET_KILL_PROCESS },
        ])
    }

    /// The architecture check, then nr loaded, then before (checks on nr), then ptrace,
    /// process_vm_writev and pidfd_getfd refused with EPERM and pidfd_open with ENOSYS,
    /// everything else allowed.
    fn native_refusals(before: &[SockFilter]) -> Vec<SockFilter> {
        let mut f = vec![
            SockFilter { code: LD_W_ABS, jt: 0, jf: 0, k: 4 }, // seccomp_data.arch
            SockFilter { code: JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 },
            SockFilter { code: RET_K, jt: 0, jf: 0, k: RET_KILL_PROCESS },
            SockFilter { code: LD_W_ABS, jt: 0, jf: 0, k: 0 }, // seccomp_data.nr
        ];
        f.extend(before.iter().map(|s| SockFilter { code: s.code, jt: s.jt, jf: s.jf, k: s.k }));
        f.extend([
            SockFilter { code: JEQ_K, jt: 4, jf: 0, k: 101 }, // ptrace
            SockFilter { code: JEQ_K, jt: 3, jf: 0, k: 311 }, // process_vm_writev
            SockFilter { code: JEQ_K, jt: 2, jf: 0, k: 438 }, // pidfd_getfd
            SockFilter { code: JEQ_K, jt: 2, jf: 0, k: 434 }, // pidfd_open
            SockFilter { code: RET_K, jt: 0, jf: 0, k: RET_ALLOW },
            SockFilter { code: RET_K, jt: 0, jf: 0, k: RET_ERRNO | EPERM },
            SockFilter { code: RET_K, jt: 0, jf: 0, k: RET_ERRNO | ENOSYS },
        ]);
        f
    }

    /// In the child before its exec: no new privileges, the ruleset, then the filter f (built
    /// before the fork: the closure that calls this must not allocate).
    pub fn confine(ruleset: Option<c_int>, f: &[SockFilter]) -> std::io::Result<()> {
        let prog = SockFprog { len: f.len() as u16, filter: f.as_ptr() };
        // SAFETY: prctl and landlock_restrict_self read only prog and f, which live across the calls.
        let ok = unsafe {
            prctl(PR_SET_NO_NEW_PRIVS, 1 as c_long, 0 as c_long, 0 as c_long, 0 as c_long) == 0
                && ruleset.is_none_or(|fd| syscall(SYS_LANDLOCK_RESTRICT_SELF, c_long::from(fd), 0 as c_long) == 0)
                && prctl(PR_SET_SECCOMP, c_long::from(SECCOMP_MODE_FILTER), &raw const prog) == 0
        };
        if ok { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }
}

#[test]
fn the_target_is_the_one_process_that_holds_the_marker() {
    const MARKER: &str = "plimsoll-attach-target-0a1b2c";
    let mut target = Command::new("sh").args(["-c", "read x", MARKER]).stdin(Stdio::piped()).spawn().unwrap();
    // Wait until the shell has started under its new command line.
    let pid = target.id();
    for _ in 0..100 {
        let mut cmdline = Vec::new();
        if std::fs::File::open(format!("/proc/{pid}/cmdline")).and_then(|mut f| f.read_to_end(&mut cmdline)).is_ok()
            && cmdline.windows(MARKER.len()).any(|w| w == MARKER.as_bytes())
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (code, report) = run(&["attach-test", MARKER]);
    drop(target.stdin.take());
    let _ = target.wait();
    assert_eq!(code, Some(0), "{report}");
    assert!(report.starts_with(&format!("target {pid}\n")), "{report}");
    let got = routes(&report);
    assert_eq!(got.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ROUTES, "{report}");
    // A sibling, not a child: what each route gives depends on this machine's Yama; each is
    // `open` or an error's code.
    for (name, outcome) in got {
        assert!(
            outcome == "open" || outcome.starts_with('E') || outcome.starts_with("pidfd_open=E"),
            "{name}: {outcome}"
        );
    }

    let (code, report) = run(&["attach-test", "plimsoll-attach-nobody-9z8y7x"]);
    assert_eq!((code, report.as_str()), (Some(3), "target none\n"));
}

#[test]
fn a_malformed_command_is_refused() {
    for args in [
        &["attach-test"][..],
        &["attach-test", "short"],
        &["attach-test", "has space marker"],
        &["attach-test", "a", "b"],
    ] {
        assert_eq!(run(args), (Some(2), String::new()), "{args:?}");
    }
}
