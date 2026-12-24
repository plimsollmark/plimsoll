package sessionkit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// notebookDriver runs the cells of argv[1], a JSON list, in V8's own notebook mode (the
// inspector's replMode) and prints a JSON list of answers: what kernel.js prints for a
// cell, or "error" for one that raised.
const notebookDriver = `(async () => {
const { inspect } = require("node:util"), { Session } = require("node:inspector"), { JSON, Promise, process } = global;
const session = new Session(), answers = [];
session.connect();
for (const expression of JSON.parse(process.argv[1])) answers.push(await new Promise((done, failed) =>
  session.post("Runtime.evaluate", { expression, replMode: true, awaitPromise: true, returnByValue: true }, (err, r) =>
    err ? failed(err) : done(r.exceptionDetails ? "error" : r.result.type === "undefined" ? "" : inspect(r.result.value)))));
process.stdout.write(JSON.stringify(answers));
})()`

// kernelAnswers runs cells in one kernel.js on the machine's node, started as the launcher
// starts it, and returns each cell's output, or "error" for one that raised.
func kernelAnswers(t *testing.T, cells []string) []string {
	t.Helper()
	path, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node on this machine's PATH: kernel.js cannot run here")
	}
	dir, err := os.MkdirTemp("", "cells") // short: a Unix socket's path is limited to 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	out, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	argv := command["javascript"]
	cmd := exec.Command(path, append(slices.Clone(argv[1:]), dir)...)
	cmd.Dir, cmd.Stdout = dir, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(30 * time.Second)
	for ; ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("kernel.js was not ready within 30 seconds")
		}
	}
	var answers []string
	for _, code := range cells {
		conn, err := net.Dial("unix", filepath.Join(dir, "ctl.sock"))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(deadline)
		if err := json.NewEncoder(conn).Encode(map[string]string{"nonce": "n", "code": code}); err != nil {
			t.Fatal(err)
		}
		reply, err := io.ReadAll(conn)
		conn.Close()
		if err != nil {
			t.Fatalf("the cell %q: %v", code, err)
		}
		if !bytes.Contains(reply, []byte(`"ok"`)) {
			answers = append(answers, "error")
			continue
		}
		// The output so far ends with this cell's, between its start and end markers.
		all, err := os.ReadFile(out.Name())
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(string(all), "\x00")
		answers = append(answers, strings.TrimSpace(parts[len(parts)-3]))
	}
	return answers
}

// kernel.js answers a run of cells as V8's own notebook mode does.
func TestKernelJSAnswersAsTheNotebookModeDoes(t *testing.T) {
	t.Parallel()
	for _, cells := range [][]string{
		{"let x = 1, y = 2, z = 3", "let x, y = 5, z; [x, y, z].join()"},
		{"let x = 1, y = 2", "let x /* a , b */ , // c = 1\n y // end\n;[x, y].join()"},
		{"let x = 1", "let x; throw 1", "String(x)"},
		{"let x = 1", "throw 1; let x", "String(x)"},
		{"let x = 7; function get() { return x }", "let x; String(get())"},
		{"let x = 1", "{ let x; } x", "for (let x; ; ) break; x"},
		{"let a = 1, c = 2", "let { a, b = 3 } = {}, c; [a, b, c].join()"},
		{"var v = 3", "var v; v"},
		// No semicolon after a declaration with no value, and a next line that would
		// continue a value.
		{"let x\n(2)"}, {"let x\n[3].join()"}, {"let x\n`t`"}, {"let x\n/a/.test('a')"}, {"let x\n(await 3)"},
		{"class A{}class B{}class C{}let q;class D{}const w=1;[typeof B, typeof q, typeof D, w].join()"},
		{"class A{}let x=1;let y;class B{}\nString(y)+x"},
		{"class A{}\n[1].length"}, {"function f(){return 1}class A{}f()"},
		{"let x = 1", "let x; await 0; String(x)"}, {"class A{}class B{}await 0;new B() instanceof B"},
		// Names Node defines with a getter alone.
		{"const crypto = require('crypto'); crypto.createHash('md5').update('').digest('hex')", "typeof crypto.randomBytes"},
		{"const navigator = { a: 1 }; navigator.a", "navigator.a"}, {"let crypto; String(crypto)"}, {"class crypto {}; typeof crypto", "crypto.name"},
		{"function navigator() {} typeof navigator", "typeof navigator"}, {"typeof crypto.subtle"},
		// The last value and a cell's own _.
		{"const _ = { f: (x) => x + 1 }; _.f(1)", "_.f(2)", "_.f(3)"}, {"let _ = 5; 1", "2", "_"}, {"function _() { return 6 } 1", "2", "_()"},
		{"let x; let x"}, {"const c"}, {"5; let x"}, {"#!/usr/bin/node\nlet x; String(x)"},
		// Names of globals the interpreter itself uses.
		{"let process, Buffer, JSON, Error, Object, Promise, String; 1", "2", "let globalThis, global; 3", "4", "throw 1", "5"},
	} {
		got := kernelAnswers(t, cells)
		exit, stdout, stderr := realNode(t, "-e", notebookDriver, string(mustJSON(t, cells)))
		var want []string
		if err := json.Unmarshal([]byte(stdout), &want); exit != 0 || err != nil {
			t.Fatalf("the notebook mode on %q: exit %d, %v, stderr %q", cells, exit, err, stderr)
		}
		if !slices.Equal(got, want) {
			t.Errorf("the cells %q: kernel.js answered %q, the notebook mode %q", cells, got, want)
		}
	}
}

// kernelProgram is the program each language's interpreter runs as on this machine.
var kernelProgram = map[string]string{"javascript": "node", "python": "python3"}

// kernelOnFIFOs starts lang's interpreter on this machine with its output on two FIFOs
// opened as launch.sh opens them: read-write for the interpreter, which never waits for a
// reader, and once more to read, so that closing the first once the interpreter is gone
// ends the reader's stream after the last byte. It returns the interpreter's directory, a
// channel closed at its exit, and a function that ends the streams and returns what each
// carried.
func kernelOnFIFOs(t *testing.T, lang string) (dir string, exited chan struct{}, output func() [2]string) {
	t.Helper()
	// The Python cells start a Node program too.
	for _, program := range []string{kernelProgram[lang], "node"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("no %s on this machine's PATH: the %s interpreter cannot run here", program, lang)
		}
	}
	dir, err := os.MkdirTemp("", "cells") // short: a Unix socket's path is limited to 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	var written [2]*os.File
	var read [2]chan string
	for i, name := range []string{"out", "err"} {
		p := filepath.Join(dir, name)
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		if written[i], err = os.OpenFile(p, os.O_RDWR, 0); err != nil {
			t.Fatal(err)
		}
		r, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		read[i] = make(chan string, 1)
		go func() {
			defer r.Close()
			b, _ := io.ReadAll(r)
			read[i] <- string(b)
		}()
	}
	path, _ := exec.LookPath(kernelProgram[lang])
	cmd := exec.Command(path, append(slices.Clone(command[lang][1:]), dir)...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, written[0], written[1]
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited = make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
	return dir, exited, func() (got [2]string) {
		for i := range written {
			_ = written[i].Close()
			got[i] = <-read[i]
		}
		return got
	}
}

// Neither interpreter keeps what a cell printed in a queue of its own, or prints through a
// descriptor a program the cell started can change: when a cell ends its interpreter,
// every byte it wrote is in the pipe. Node writes to a pipe without waiting for the reader,
// and loses at exit what the pipe had no room for; and a Node program that was handed the
// interpreter's streams turns the waiting off for every holder of them, and leaves it off
// when it is killed. A pipe holds 16 pages and gives a line of more than half a page a page
// to itself, so the 30 lines of 2,100 bytes fill it; the 200,000 bytes are more than any
// pipe holds. On this machine's node and python3; the session conformance suite runs the
// same on each image's.
func TestKernelsWriteACellsOutputBeforeTheCellEnds(t *testing.T) {
	t.Parallel()
	lines := strings.Repeat(strings.Repeat("r", 2099)+"\n", 30)
	const child = `'console.log("child up"); console.error("child up"); require("fs").writeFileSync("child-up", ""); setInterval(() => {}, 1000)'`
	jsChild := `const child = require("child_process").spawn(process.execPath, ["-e", ` + child + `], { stdio: "inherit" });
while (!require("fs").existsSync("child-up")) await new Promise((r) => setTimeout(r, 20));
child.kill("SIGKILL"); await new Promise((r) => child.on("exit", r));
`
	pyChild := `import os, subprocess, sys, time
child = subprocess.Popen(["node", "-e", ` + child + `])
while not os.path.exists("child-up"):
    time.sleep(0.02)
child.kill(); child.wait()
`
	const jsLines, jsBig = `for (let i = 0; i < 30; i++) { console.log("r".repeat(2099)); console.error("r".repeat(2099)); }`, `process.stdout.write("y".repeat(200000));`
	const pyLines, pyBig = "import os, sys\nfor i in range(30):\n    print('r' * 2099)\n    print('r' * 2099, file=sys.stderr)\n", "import os, sys\nsys.stdout.write('y' * 200000)\nsys.stdout.flush()"
	const jsQuit, pyQuit = "\nprocess.exit(3)", "\nos._exit(3)"
	for _, tc := range []struct{ name, lang, code, stdout, stderr string }{
		{"long lines", "javascript", jsLines + jsQuit, lines, lines},
		{"one large write", "javascript", jsBig + jsQuit, strings.Repeat("y", 200000), ""},
		{"long lines after a Node program that used the streams was killed", "javascript", jsChild + jsLines + jsQuit, "child up\n" + lines, "child up\n" + lines},
		{"one large write after a Node program that used the streams was killed", "javascript", jsChild + jsBig + jsQuit, "child up\n" + strings.Repeat("y", 200000), "child up\n"},
		{"long lines after a Node program that used the streams was killed", "python", pyChild + pyLines + pyQuit, "child up\n" + lines, "child up\n" + lines},
		{"one large write after a Node program that used the streams was killed", "python", pyChild + pyBig + pyQuit, "child up\n" + strings.Repeat("y", 200000), "child up\n"},
	} {
		t.Run(tc.lang+", "+tc.name, func(t *testing.T) {
			t.Parallel()
			dir, exited, output := kernelOnFIFOs(t, tc.lang)
			var conn net.Conn
			for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
					if conn, err = net.Dial("unix", filepath.Join(dir, "ctl.sock")); err != nil {
						t.Fatal(err)
					}
					break
				}
				select {
				case <-exited:
					t.Fatal("the interpreter exited at its start with its output on FIFOs")
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("the interpreter was not ready within 30 seconds")
				}
			}
			defer conn.Close()
			if err := json.NewEncoder(conn).Encode(map[string]string{"nonce": "n", "code": tc.code}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-exited:
			case <-time.After(30 * time.Second):
				t.Fatal("the cell's exit did not end the interpreter within 30 seconds")
			}
			got := output()
			for i, want := range []string{tc.stdout, tc.stderr} {
				if got[i] != cellMarker("start", "n")+want {
					t.Errorf("stream %d: %d bytes arrived after the start marker; want the %d the cell and its program wrote", i+1, len(got[i])-len(cellMarker("start", "n")), len(want))
				}
			}
		})
	}
}

// An interpreter that cannot open its output a second time runs no cell: it ends at its
// start, before it says it is ready, and the launcher says so with the interpreter's own
// reason, which nothing else reads. It never goes on with the descriptors a started program
// shares. Here the FIFO's mode refuses the second opening.
func TestLaunchGivesTheReasonAnInterpreterEndedAtItsStart(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root opens a FIFO whatever its mode")
	}
	// Run by the launcher as the interpreter's program: $1 is a command that spoils the
	// start, the rest is the interpreter's own command, whose last argument is its directory.
	const before = `spoil=$1; shift; for dir; do :; done; eval "$spoil"; exec "$@"`
	for _, tc := range []struct{ name, spoil, reason string }{
		{"its output cannot be opened again", `chmod 0 "$dir/out"`, "/proc/self/fd/1"},
		{"it wrote nothing", "exit 1", ""},
		{"it wrote more than a pipe holds", `head -c 65536 /dev/zero | tr '\0' z >&2; exit 1`, strings.Repeat("z", 2048)},
	} {
		for _, lang := range []string{"javascript", "python"} {
			t.Run(tc.name+", "+lang, func(t *testing.T) {
				t.Parallel()
				program, err := exec.LookPath(kernelProgram[lang])
				if err != nil {
					t.Skipf("no %s on this machine's PATH: the %s interpreter cannot run here", kernelProgram[lang], lang)
				}
				root := t.TempDir()
				in := Interpreters{Start: []string{"sh", "-c", before, "sh", tc.spoil}, Bins: map[string]string{kernelProgram[lang]: program}}
				var stderr string
				err = in.launch(context.Background(), func(ctx context.Context, argv []string, env map[string]string, _ []byte, _, _ int) (ExecResult, error) {
					ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
					cmd.Env = append(os.Environ(), "PLIMSOLL_INTERP_DIR="+filepath.Join(root, "interp"), "PLIMSOLL_WORK="+root)
					var b strings.Builder
					cmd.Stderr = &b
					err := cmd.Run()
					stderr = b.String()
					var exit *exec.ExitError
					if !errors.As(err, &exit) {
						return ExecResult{}, fmt.Errorf("the launcher: %v", err)
					}
					return ExecResult{ExitCode: exit.ExitCode(), Exited: exit.Exited(), Stderr: stderr}, nil
				}, lang, root)
				if !errors.Is(err, ErrLaunch) || !strings.Contains(err.Error(), "exit 3") || !strings.Contains(err.Error(), "the interpreter exited at start") || !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("a launch where %s: %v; want the launcher's sentence and %.40q", tc.name, err, tc.reason)
				}
				if len(stderr) > 2200 {
					t.Errorf("the launcher passed on %d bytes; want at most 2,048 of the interpreter's", len(stderr))
				}
				if _, err := os.Stat(filepath.Join(root, "interp", "ready")); err == nil {
					t.Error("the interpreter said it was ready before it ended")
				}
			})
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
