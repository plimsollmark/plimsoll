package sessionkit

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
		{"let x; let x"}, {"const c"}, {"5; let x"}, {"#!/usr/bin/node\nlet x; String(x)"},
		// Names of globals the interpreter itself uses.
		{"let process, Buffer, JSON, Error, Promise, String; 1", "2", "let globalThis, global; 3", "4", "throw 1", "5"},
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

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
