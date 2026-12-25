// Package sessionkit holds what every session provider runs inside its sandbox to
// keep the boundary between calls: the process lister that records a fresh
// sandbox's own processes, the sweep that runs after every call, and the
// interpreters a session may keep alive between calls (interp.go). The programs
// are node scripts passed in argv, so a provider needs nothing in its image beyond
// node and sh, and a leftover process cannot append to a script read from stdin.
// Each provider supplies only its exec and its own lifecycle (stop and start,
// pause and unpause).
//
// What makes the sweep's verdict trustworthy, measured on 2026-09-28 against an
// OpenShell v0.1.2 gateway:
//
//   - A process a call starts outlives the call: a cancelled exec kills at most the
//     command's process group, and a normal exit kills nothing. The sweep kills every
//     process except the sandbox's own (PID 1 and the main process, recorded when the
//     sandbox became ready by PID, start time and command line), the processes the
//     session keeps on purpose (live interpreters), its own ancestors and itself, by
//     PID, until a scan finds none and nothing was started while it looked.
//   - A process is alive while any of its threads is, not while its /proc entry says
//     so: a main thread that called pthread_exit leaves the entry a zombie with its
//     other threads running. A read that does not answer is never taken for death,
//     a process that left before it was read may have started another, and one that
//     stays unreadable, or that cannot be killed, makes the verdict a failure (clearFn).
//   - In a virtual machine (E2B) /proc also shows the kernel's own threads, which
//     ignore SIGKILL and come and go on their own; every script skips them by their
//     PF_KTHREAD flag, which no user process can set. A container shows none.
//   - The verdict is the sweep's exit status alone, which code in the sandbox cannot
//     forge without attaching to it. The provider prevents that: openshell does not read
//     Yama's ptrace_scope for this (Kata's guest kernels have no Yama) but runs the native
//     helper's attach test at each session open, as a call's code is started, against a
//     program started as the sweep is, and opens no session unless every route is refused:
//     ptrace, process_vm_writev, the memory file's write and pidfd_getfd, and on x86-64 the
//     three system calls again through the x32 entry (nativehelper.AttachRoutes). The test is
//     a list of routes, so a route it does not try is not proved closed. Docker refuses a
//     host whose Yama ptrace_scope would allow an attach (which covers the moment before the
//     guard loads) and runs the sweep as the native helper (NativeSweeper), non-dumpable from
//     its exec (which covers the rest); a node sweep elsewhere is made non-dumpable by a
//     runner guard. Node's own
//     debugger is the other way in, opened by SIGUSR1 from any process of the same
//     user; every script here starts with it shut (NodeArgv, node.go).
package sessionkit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
)

// Sweep exit statuses; any other status, or no status, means the boundary is unproven.
const (
	SweepClean        = 0  // no process but the sandbox's own and the kept ones; disk within budget
	SweepOverBudget   = 10 // clean, but the session's files exceed the budget
	SweepUnmeasurable = 11 // clean, but a directory could not be read
)

// QuiesceClean is the quiesce's exit status when every process of the session is
// stopped or gone. Any other status, or no status, means it is not, which is a
// boundary the sweep's own statuses do not cover: the call must not start.
const QuiesceClean = 0

// MaxDiskEntries bounds the sweep's walk of the session's directories: past it the
// session counts as over its disk budget, since a walk of every entry must stay
// bounded.
const MaxDiskEntries = 200000

// clearFn is what the quiesce and the sweep share: the liveness test and the kill
// loop. Both ran their own copy of the loop, and both skipped a process their
// liveness test could not answer for, which left it unkilled and the round clean
// (round-5 review, 2026-10-08).
//
//   - A process whose main thread called pthread_exit shows in /proc as a zombie while
//     its other threads run on (measured 2026-09-28 on the runner image's base), so a
//     state of Z or X on the entry itself proves nothing: every thread under task/ must
//     read dead before the process does.
//   - A process that was listed and cannot be read is unresolved, whatever the error,
//     and an unresolved process keeps the loop going: it is looked for again next round,
//     and a loop that never resolves ends as a failure, never clean. One that is gone is
//     no exception: it may have started another before it left, so a chain in which each
//     process starts the next and exits was once called clean while it ran.
//   - Nothing the listing missed may count as absent either. Linux lists /proc in pid
//     order, one entry at a time, so a process that got a low pid while the listing was
//     past it (pids start again at the bottom once the highest is given out) is not in it,
//     and its parent, listed last, may be gone by then. So a scan during which a pid was
//     given out (the last field of /proc/loadavg, this pid namespace's own) is not clean.
//     A pid is given out a moment before its process can be listed; the process that asked
//     for it is running for that whole moment, so it is in the first of two listings, or
//     the new one is in the second.
//   - A kept interpreter may start threads and processes of its own while the scans run,
//     so the loop looks again after 0.1 ms and gives up only past 50 rounds and one second.
//     The pause is short on purpose: a thread that runs one program after another starts the
//     next within about a millisecond of the kill, and the clean moment is the one between.
//   - A kept interpreter ("interp:" before its identity) is stopped, SIGSTOP, while the loop
//     looks and let go on, SIGCONT, on every way out of it: loops in it that start programs left
//     no such moment under gVisor, which starts a program slowly, and the session ended. The
//     stop only makes the moment likely. It proves nothing and the rule does not rest on it,
//     since code of the session can wake the interpreter at once (QuiesceScript). The signal
//     goes to the identity, never to a process that took its PID; nothing else kept is stopped
//     (the relays, the sandbox's own processes, E2B's agent among them). A sweep that is killed
//     leaves it stopped and exits with no status of its own, so the session ends or restarts.
//   - Every process that is not kept is killed whatever its liveness reads, since a
//     thread created after the listing is invisible to that read. A process counts as
//     signalled, by the identity it was read under (PID and start time), only once
//     the kill succeeded or the kernel said it was gone; a kill refused for
//     permission leaves it unresolved, so it can end the verdict only as a failure.
//   - A true zombie (every thread read, every one dead) ends the loop, but only after
//     it has been signalled, so a process misread as one is killed before any round
//     can be called clean.
//   - gVisor lists no threads under task/ for a zombie, and none for a process whose
//     leader has exited while another thread runs either; both read Z (measured
//     2026-10-15 under runsc), so live() reads both as running. Their thread count
//     tells them apart, as on Linux: the half-exited process counts its live threads
//     beside the leader, a zombie counts the leader alone. Inside the kill loop only,
//     where a process resolves only once a SIGKILL to it succeeded, a process that
//     lists no threads and reads Z or X with a count of exactly 1 (lone) is dead: a
//     Python cell's child, killed by the sweep and not yet reaped by its idle
//     interpreter, is such a zombie, and once ended every session it ran in. The read
//     alone proves nothing: a stat read can catch a dead leader while a non-leader
//     thread execs into its PID and read X with one thread (reproduced in review under
//     runsc, 2026-10-15). What makes it sound is the kill that must come first: gVisor
//     applies a SIGKILL to every thread, an exec in progress included, so the thread
//     taking over the PID dies anyway. live() itself is unchanged, so the lister and
//     the identity check, where no kill comes first, read such a process as running,
//     as before.
const clearFn = `function kthread(f){return (Number(f[6])&0x200000)!==0}
function gone(e){return !!e&&(e.code==="ENOENT"||e.code==="ESRCH")}
function lone(d){let tasks;try{tasks=fs.readdirSync("/proc/"+d+"/task")}catch{return false}
if(tasks.length!==0)return false;let st;try{st=fs.readFileSync("/proc/"+d+"/stat","latin1")}catch{return false}
const f=st.slice(st.lastIndexOf(")")+2).split(" ");return (f[0]==="Z"||f[0]==="X")&&f[17]==="1"}
function live(d){let tasks;try{tasks=fs.readdirSync("/proc/"+d+"/task")}catch{return true}
if(tasks.length===0)return true;
for(const t of tasks){let st;
try{st=fs.readFileSync("/proc/"+d+"/task/"+t+"/stat","latin1")}catch{return true}
const s=st.slice(st.lastIndexOf(")")+2).split(" ")[0];if(s!=="Z"&&s!=="X")return true}
return false}
function ancestors(){const self=String(process.pid);const up=new Set([self]);
for(let p=self;;){let st;try{st=fs.readFileSync("/proc/"+p+"/stat","latin1")}catch{break}
const pp=st.slice(st.lastIndexOf(")")+2).split(" ")[1];if(!pp||pp==="0"||up.has(pp))break;up.add(pp);p=pp}
return up}
// lastPid is the newest pid given out in this pid namespace; pids lists every process, twice.
function lastPid(){return fs.readFileSync("/proc/loadavg","latin1").trim().split(" ")[4]}
function pids(){const ls=()=>fs.readdirSync("/proc").filter(d=>/^[0-9]+$/.test(d));return new Set([...ls(),...ls()])}
// clear runs clearing with the kept interpreters stopped: it reads "interp:" off the identities it marks.
function clear(list,up){const mark="interp:",stop=list.filter(k=>k.startsWith(mark)).map(k=>k.slice(mark.length));
const keep=new Set(list.map(k=>k.startsWith(mark)?k.slice(mark.length):k));
const each=sig=>{for(const k of stop){const d=k.split(":")[0];try{const st=fs.readFileSync("/proc/"+d+"/stat","latin1");
if(d+":"+st.slice(st.lastIndexOf(")")+2).split(" ")[19]+":"+fs.readFileSync("/proc/"+d+"/cmdline").toString("hex")===k)process.kill(+d,sig)}catch{}}};
try{each("SIGSTOP");return clearing(keep,up)}finally{each("SIGCONT")}}
// clearing kills every process that is not in keep, not an ancestor and not itself, until
// a scan finds none that could still be running, none it could not read, every one it
// can see signalled, and no pid given out while it listed them. It returns null when it gave up, which is the caller's
// non-zero exit.
function clearing(keep,up){const nap=()=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,0.1);
const hit=new Set(),began=performance.now();let rounds=0,killed=0;
for(;;){const doomed=[],last=lastPid(),listed=pids();let unresolved=lastPid()===last?0:1;
for(const d of listed){if(up.has(d))continue;
let st;try{st=fs.readFileSync("/proc/"+d+"/stat","latin1")}catch{unresolved++;continue}
const f=st.slice(st.lastIndexOf(")")+2).split(" ");if(kthread(f))continue;
let cmd;try{cmd=fs.readFileSync("/proc/"+d+"/cmdline").toString("hex")}catch{unresolved++;continue}
const id=d+":"+f[19];if(keep.has(id+":"+cmd))continue;
doomed.push([+d,id]);if(!hit.has(id)||(live(d)&&!lone(d)))unresolved++}
if(unresolved===0)return {rounds,killed};
if(++rounds>50&&performance.now()-began>1000)return null;
for(const [p,id] of doomed){try{process.kill(p,"SIGKILL");killed++;hit.add(id)}catch(e){if(gone(e))hit.add(id)}}
nap()}}
`

// ListScript lists every process except itself and its ancestors, and reads the
// host's Yama ptrace_scope, as JSON on stdout. Its output is trusted only where no
// call's code can have run: in a sandbox just created or just started, or right
// after a clean sweep when no interpreter is alive.
const ListScript = clearFn + `const fs=require("node:fs");const self=String(process.pid);const skip=new Set([self]);
for(let p=self;;){let st;try{st=fs.readFileSync("/proc/"+p+"/stat","latin1")}catch{break}
const pp=st.slice(st.lastIndexOf(")")+2).split(" ")[1];if(!pp||pp==="0"||skip.has(pp))break;skip.add(pp);p=pp}
const procs=[];for(const d of fs.readdirSync("/proc")){if(!/^[0-9]+$/.test(d)||(skip.has(d)&&d!=="1")||!live(d))continue;
try{const st=fs.readFileSync("/proc/"+d+"/stat","latin1");const f=st.slice(st.lastIndexOf(")")+2).split(" ");if(kthread(f))continue;
const raw=fs.readFileSync("/proc/"+d+"/cmdline","latin1");const cmd=raw.split("\0").join(" ").trim();
const um=/^Uid:\s+(\d+)/m.exec(fs.readFileSync("/proc/"+d+"/status","latin1"));
procs.push({pid:+d,ppid:+f[1],state:f[0],start:f[19],uid:um?+um[1]:-1,cmd,cmdHex:Buffer.from(raw,"latin1").toString("hex")})}catch{}}
let ptrace="";try{ptrace=fs.readFileSync("/proc/sys/kernel/yama/ptrace_scope","latin1").trim()}catch{}
process.stdout.write(JSON.stringify({ptrace,procs}))`

// QuiesceScript kills every process in the sandbox that is not plimsoll's own, until
// a scan finds none: the interpreters a session keeps included, since a process the
// session's code controls must not be running when plimsoll starts a process of its
// own. Arguments: the identities to leave alone (the sandbox's own processes and the
// relays, which are plimsoll's). Its exit status is the verdict (QuiesceClean); its
// stdout is a summary for the log only.
//
// Why killing and not stopping, which would keep a session's cell state: a stopped
// process can arrange its own resume before it is stopped, with no other process
// involved. SIGCONT takes effect when it is generated, and the kernel generates it for
// asynchronous file descriptor notifications (fcntl F_SETSIG), POSIX timers and message
// queues; a seccomp filter cannot tell those apart from the uses a language runtime
// makes of them, since the signal travels in a structure, not an argument. The
// round-4 review measured a stopped process going back to sleeping through F_SETSIG
// alone (2026-10-08). A killed process has no such recourse, and with every parent dead no new
// one appears.
//
// What the window is: until a program of plimsoll's has loaded the runner guard, a
// process of the same uid can open its stdin and stdout (its memory too, where nothing
// refuses an attach: docker opens no session on a host whose Yama ptrace_scope is 0, and
// openshell none whose attach test finds a route open), and a descriptor
// opened before PR_SET_DUMPABLE=0 stays usable afterwards. The project
// runner's plan arrives on that stdin and carries the key its report is authenticated
// with.
const QuiesceScript = clearFn + `const fs=require("node:fs");const out=clear(process.argv.slice(1),ancestors());
if(out===null)process.exit(1);
process.stdout.write(JSON.stringify(out))`

// SweepScript kills every process that is not kept, not an ancestor and not itself,
// until a scan finds none, then measures the session's directories, unless the budget
// is 0, which measures nothing. Arguments: the disk budget in bytes (0 = none), the
// entry bound, how to measure (Measure), the directories to measure (joined by
// commas), then the identities to keep (pid:starttime:cmdline-hex, so a process that
// lands on a kept PID in the same clock tick is kept only if its command line matches
// too; an interpreter's has "interp:" before it, see clearFn). Its exit status is the verdict (the Sweep* constants); its stdout is a summary
// for the log only.
//
// Run as root (E2B), the walk reads a folder of any mode and changes none; one it cannot
// read is SweepUnmeasurable. Run as the session's own user (openshell), it reads a folder
// that user may not read (a mode the guest set, 000 say) by setting it to 0700, and puts
// back the exact mode once the walk is over, so its entries are counted and the folders
// beneath it walked, and the next call meets the folder as the guest left it (the helper's
// listing, a snippet's readdir). Both changes go through a handle on that very folder
// (O_PATH, a link refused; /proc/self/fd/N), never its path, which a kept interpreter can
// point elsewhere meanwhile. Every folder it opened is put back in a finally, whatever
// ended the walk (over the budget, past the entry bound, a folder it could not read); a
// mode it cannot put back, or one that reads back other than it was, is
// SweepUnmeasurable, so a session whose files changed behind it ends. A folder deleted
// since its name was read holds nothing.
//
// Names are read and passed back as bytes, one letter each (raw): read as UTF-8, a name
// that is not UTF-8 comes back as another, which lstat does not find, so the file, or the
// folder and all beneath it, went uncounted (hunt-security-127).
const SweepScript = clearFn + `const fs=require("node:fs");const [budget,maxEntries,measure,dirList,...keepList]=process.argv.slice(1);
const cleared=clear(keepList,ancestors());
if(cleared===null)process.exit(1);
const {rounds,killed}=cleared;
let bytes=0,entries=0;const dirs=dirList.split(",").filter(Boolean);const raw=p=>Buffer.from(p,"latin1");
if(+budget>0&&measure==="statfs"){for(const d of dirs){let s;try{s=fs.statfsSync(d)}catch{process.exit(11)}
bytes+=(s.blocks-s.bfree)*s.bsize}if(bytes>+budget)process.exit(10)}
else if(+budget>0){const opened=[];let code=0;const O_PATH=0o10000000,{O_NOFOLLOW,O_DIRECTORY}=fs.constants;
const restore=o=>{try{fs.chmodSync(o.h,o.mode);return (fs.statSync(o.h).mode&0o7777)===o.mode}catch{return false}};
try{walk:while(dirs.length>0){const dir=dirs.pop();let names;
try{names=fs.readdirSync(raw(dir),"latin1")}catch(e){if(gone(e))continue;let st;try{st=fs.lstatSync(raw(dir))}catch{code=11;break}if(!st.isDirectory())continue;
if(process.getuid()===0){code=11;break}
try{const h="/proc/self/fd/"+fs.openSync(raw(dir),O_PATH|O_NOFOLLOW|O_DIRECTORY);opened.push({h,mode:fs.statSync(h).mode&0o7777});
fs.chmodSync(h,0o700);names=fs.readdirSync(h,"latin1")}catch{code=11;break}}
for(const n of names){const p=dir+"/"+n;let st;try{st=fs.lstatSync(raw(p))}catch{continue}
if(++entries>+maxEntries){code=10;break walk}bytes+=st.blocks*512;if(bytes>+budget){code=10;break walk}
if(st.isDirectory())dirs.push(p)}}}
finally{for(const o of opened)if(!restore(o))code=11}
if(code!==0)process.exit(code)}
process.stdout.write(JSON.stringify({rounds,killed,bytes,entries}))`

// CheckScript checks identities a launcher or a relay reported, each given as
// kind:pid:starttime:cmdline-hex, and exits 0 when every one holds and 1 otherwise,
// saying why on stderr (for a log; only the status counts):
//   - relay: the process is live with that start time and command line, and its
//     parent is 0 (docker exec gives its process no parent in the container, and
//     code in it cannot make one; the container's init has parent 0 too, which the
//     command line, checked against the relay's own on the host first, rules out);
//     relay@N: the same, with parent N (on E2B, envd, which starts every relay and
//     which the session's code cannot ask to start anything without its token);
//   - interp: the process is live with that start time and command line, and no
//     other live process has the same command line.
//
// A launcher and a relay print their identities on stdout, and on docker code of the
// session can write into a new process's stdout while it starts, so it could name a
// process of its own for the sweep to keep. The host first requires the reported
// command line to be the one plimsoll started (argvHex), so only a process running
// that very program can be named. The provider runs this check as a user
// the session's code is not, so nothing in the sandbox can write into the check or
// change how it exits.
const CheckScript = clearFn + `const fs=require("node:fs");const procs=[];
for(const d of fs.readdirSync("/proc")){if(!/^[0-9]+$/.test(d)||!live(d))continue;let st,cmd;
try{st=fs.readFileSync("/proc/"+d+"/stat","latin1");cmd=fs.readFileSync("/proc/"+d+"/cmdline").toString("hex")}catch{continue}
const f=st.slice(st.lastIndexOf(")")+2).split(" ");procs.push({pid:d,ppid:f[1],start:f[19],cmd})}
const why=[];if(process.argv.length<2)why.push("nothing to check");
for(const w of process.argv.slice(1)){const [kind,pid,start,cmd]=w.split(":");const p=procs.find(q=>q.pid===pid);
if(!p){why.push(pid+": no live process");continue}if(p.start!==start||p.cmd!==cmd){why.push(pid+": another start or command line");continue}
if(kind==="relay"||kind.startsWith("relay@")){const want=kind==="relay"?"0":kind.slice(6);if(p.ppid!==want)why.push(pid+": parent "+p.ppid)}
else if(kind==="interp"){const n=procs.filter(q=>q.cmd===cmd).length;if(n!==1)why.push(pid+": "+n+" processes with its command line")}
else why.push(pid+": unknown kind")}
if(why.length>0)process.stderr.write(why.join("; ")+"\n");process.exit(why.length>0?1:0)`

// CheckArgv is the check's command line for identities given as kind:identity.
func CheckArgv(ids []string) []string { return append(NodeArgv("-e", CheckScript), ids...) }

// ListArgv is the lister's command line.
func ListArgv() []string { return NodeArgv("-e", ListScript) }

// Measure is how the sweep measures a session's files against its budget.
type Measure string

const (
	// MeasureStatfs reads the usage of each directory's filesystem: for directories
	// that are each a size-capped tmpfs of their own (docker's), everything on them,
	// a file deleted while a process holds it open included, and nothing the
	// session's code can steer.
	MeasureStatfs Measure = "statfs"
	// MeasureWalk walks the directories and sums what lstat reports, up to
	// MaxDiskEntries entries, for directories on a filesystem the session shares
	// (openshell's /tmp). Code of the session can hide files from it (one deleted
	// while a process holds it open, a directory swapped for a link mid-walk), so it
	// is an estimate of what the session keeps, not a bound.
	MeasureWalk Measure = "walk"
)

// SweepArgv is the sweep's command line: the disk budget (0 measures nothing), how
// to measure, the directories it measures, and every process identity to keep.
func SweepArgv(diskBytes int64, measure Measure, dirs []string, keep []string) []string {
	return append(NodeArgv("-e", SweepScript, strconv.FormatInt(diskBytes, 10),
		strconv.Itoa(MaxDiskEntries), string(measure), strings.Join(dirs, ",")), keep...)
}

// Sweeper is the program a session's sweep and quiesce run as. The rule is one, written twice:
// the node scripts above, which every provider can run (node is in every image a session
// starts), and the native helper's sweep and quiesce commands
// (sandbox/internal/nativehelper/program/src/sweep.rs), which only a provider whose images
// carry the helper verified at startup can run, and which start without node. Both take the
// same arguments and exit with the same statuses; sandbox's TestDockerSweepProgramsAgree and
// this package's TestSweepProgramsAgreeInANamespace run the same leftover cases against both
// and require the same verdicts.
type Sweeper int

const (
	// NodeSweeper runs SweepScript and QuiesceScript under node: the zero value, every
	// provider's but docker's.
	NodeSweeper Sweeper = iota
	// NativeSweeper runs the native helper at nativehelper.InContainer (nativehelper.Sweep,
	// nativehelper.Quiesce). It measures by statfs only: with a budget and MeasureWalk it
	// refuses the command (exit 2), which Life reads as an unproven sweep, so a provider that
	// set it with the walk would end its sessions at the first sweep, never pass one unmeasured.
	NativeSweeper
)

// SweepArgv is the sweep's command line for s: the same arguments as the package's SweepArgv,
// behind node and SweepScript or behind the helper's sweep command.
func (s Sweeper) SweepArgv(diskBytes int64, measure Measure, dirs []string, keep []string) []string {
	if s == NativeSweeper {
		return append(append(append([]string(nil), nativehelper.Sweep...), strconv.FormatInt(diskBytes, 10),
			strconv.Itoa(MaxDiskEntries), string(measure), strings.Join(dirs, ",")), keep...)
	}
	return SweepArgv(diskBytes, measure, dirs, keep)
}

// QuiesceArgv is the quiesce's command line for s.
func (s Sweeper) QuiesceArgv(own []string) []string {
	if s == NativeSweeper {
		return append(append([]string(nil), nativehelper.Quiesce...), own...)
	}
	return QuiesceArgv(own)
}

// QuiesceArgv is the quiesce's command line: the identities to leave alone, which are
// plimsoll's own processes (the sandbox's own and the relays). Everything else in the
// sandbox is killed, the session's interpreters included.
func QuiesceArgv(own []string) []string {
	return append(NodeArgv("-e", QuiesceScript), own...)
}

// Process is one entry of the lister's output.
type Process struct {
	PID    int    `json:"pid"`
	PPID   int    `json:"ppid"`
	State  string `json:"state"`
	Start  string `json:"start"`
	UID    int    `json:"uid"` // the real uid, -1 when it could not be read
	Cmd    string `json:"cmd"`
	CmdHex string `json:"cmdHex"` // the raw command line, NUL separators included
}

// Identity is the form the sweep keeps a process by.
func (p Process) Identity() string {
	return strconv.Itoa(p.PID) + ":" + p.Start + ":" + p.CmdHex
}

// Listing is the lister's output.
type Listing struct {
	Ptrace string    `json:"ptrace"`
	Procs  []Process `json:"procs"`
}

// ParseListing decodes the lister's stdout.
func ParseListing(stdout []byte) (Listing, error) {
	var l Listing
	if err := json.Unmarshal(stdout, &l); err != nil {
		return Listing{}, fmt.Errorf("the process list is not JSON: %w", err)
	}
	return l, nil
}

// Baseline reads the lister's output from a sandbox no call has touched and returns
// the identities of its own processes, which every sweep keeps. It refuses anything
// but PID 1 and one main process (a child of PID 1) running main. With
// requirePtrace it also refuses a host whose ptrace_scope is missing or 0: there,
// code in the sandbox could attach to the sweep and forge its exit status.
func Baseline(stdout []byte, main []string, requirePtrace bool) ([]string, error) {
	l, err := ParseListing(stdout)
	if err != nil {
		return nil, err
	}
	if requirePtrace {
		if scope, err := strconv.Atoi(l.Ptrace); err != nil || scope < 1 {
			return nil, fmt.Errorf("the host's kernel.yama.ptrace_scope reads %q; sessions need 1 or more, since at 0 code in the sandbox could attach to the sweep that ends each call and forge its verdict", l.Ptrace)
		}
	}
	var keep []string
	mains := 0
	want := strings.Join(main, " ")
	for _, pr := range l.Procs {
		switch {
		case pr.PID == 1:
		case pr.PPID == 1 && pr.Cmd == want:
			mains++
		default:
			return nil, fmt.Errorf("an untouched sandbox runs an unexpected process: pid %d ppid %d %q", pr.PID, pr.PPID, pr.Cmd)
		}
		keep = append(keep, pr.Identity())
	}
	if mains != 1 || len(keep) != 2 {
		return nil, fmt.Errorf("an untouched sandbox runs %d processes, %d of them the main process; want PID 1 and one main process", len(keep), mains)
	}
	return keep, nil
}

// BaselineSettled is Baseline for a main process that a program of plimsoll's becomes by
// exec after saying it started: docker's session shell writes the open's marker and then
// execs main, so a listing taken in between shows the shell (before, its whole command
// line) as the one child of PID 1 (hunt-quality-102: the open failed then, with "an
// untouched sandbox runs an unexpected process"). On exactly that listing, list is called
// again, pausing 10 ms and then twice as long each time up to 200 ms, until ctx ends; the
// shell must still be the same process (the same pid and start time) on every listing
// that shows it, and the listing accepted is one Baseline accepts whose main process has
// that pid and start time: an exec keeps both. So it accepts nothing Baseline would
// refuse, and refuses what Baseline would accept when main is another process than the
// one that wrote the marker. Any other listing Baseline refuses is refused at once. It
// returns the listing accepted, for checks of its own, and Baseline's identities.
func BaselineSettled(ctx context.Context, list func(context.Context) ([]byte, error), main, before []string, requirePtrace bool) ([]byte, []string, error) {
	stdout, err := list(ctx)
	if err != nil {
		return nil, nil, err
	}
	keep, err := Baseline(stdout, main, requirePtrace)
	if err == nil {
		return stdout, keep, nil
	}
	shell, ok := pendingMain(stdout, before, requirePtrace)
	if !ok {
		return nil, nil, err
	}
	for wait := 10 * time.Millisecond; ; wait = min(2*wait, 200*time.Millisecond) {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, nil, fmt.Errorf("%w; the main process (pid %d) had not become %q when the open's deadline ended: %w", err, shell.PID, strings.Join(main, " "), ctx.Err())
		case <-t.C:
		}
		stdout, lerr := list(ctx)
		if lerr != nil {
			return nil, nil, lerr
		}
		keep, berr := Baseline(stdout, main, requirePtrace)
		if berr == nil {
			l, _ := ParseListing(stdout) // Baseline parsed it
			for _, pr := range l.Procs {
				if pr.PID != 1 && (pr.PID != shell.PID || pr.Start != shell.Start) {
					return nil, nil, fmt.Errorf("the main process is pid %d started at %s, not pid %d started at %s, which wrote the open's marker", pr.PID, pr.Start, shell.PID, shell.Start)
				}
			}
			return stdout, keep, nil
		}
		again, ok := pendingMain(stdout, before, requirePtrace)
		if !ok || again.PID != shell.PID || again.Start != shell.Start {
			return nil, nil, berr
		}
	}
}

// pendingMain reports the one process of a listing that Baseline refused only because the
// child of PID 1 still runs before (byte for byte, its whole command line): PID 1, and one
// child of PID 1 running before, and nothing else, on a host Baseline's ptrace rule allows.
func pendingMain(stdout []byte, before []string, requirePtrace bool) (Process, bool) {
	l, err := ParseListing(stdout)
	if err != nil || len(l.Procs) != 2 {
		return Process{}, false
	}
	if scope, err := strconv.Atoi(l.Ptrace); requirePtrace && (err != nil || scope < 1) {
		return Process{}, false
	}
	want := hex.EncodeToString([]byte(strings.Join(before, "\x00") + "\x00"))
	var shell Process
	init := false
	for _, pr := range l.Procs {
		switch {
		case pr.PID == 1:
			init = true
		case pr.PPID == 1 && pr.CmdHex == want:
			shell = pr
		default:
			return Process{}, false
		}
	}
	return shell, init && shell.PID != 0
}

// BaselineAll reads the lister's output from a virtual machine no call has touched and
// returns the identities of all its processes, which every sweep keeps: a machine
// runs an init and system services, not docker's PID 1 and one main process. Nothing
// of the session's has run, so every process listed is the machine's own. It refuses a
// listing without PID 1, and one where a process runs as guest, the uid the session's
// code will run as: the guest could signal or attach to a process of its own uid, and
// a kept one would outlive every sweep.
func BaselineAll(stdout []byte, guest int) ([]string, error) {
	l, err := ParseListing(stdout)
	if err != nil {
		return nil, err
	}
	keep := make([]string, 0, len(l.Procs))
	init := false
	for _, pr := range l.Procs {
		if pr.UID == guest {
			return nil, fmt.Errorf("an untouched machine runs pid %d %q as uid %d, the uid the session's code runs as", pr.PID, pr.Cmd, guest)
		}
		if pr.UID < 0 {
			return nil, fmt.Errorf("an untouched machine runs pid %d %q, whose uid could not be read", pr.PID, pr.Cmd)
		}
		init = init || pr.PID == 1
		keep = append(keep, pr.Identity())
	}
	if !init {
		return nil, errors.New("the process list of an untouched machine has no PID 1")
	}
	return keep, nil
}
