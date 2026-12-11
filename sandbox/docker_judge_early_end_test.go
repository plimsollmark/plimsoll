package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// A plant may end a run before its last tick (sim_step returns 0, the shim's "0 at termination"), and the trial
// runner then writes a shorter trajectory. Its summary line must say so, so that a reader of the summary need not
// know the run's planned length to tell a short run from a full one: the mark is "ended_early" with the planned tick
// count, present only when the run stopped before it.

// stoppingPlant is a WebAssembly plant of one state and one input, built here so that no shipped plant has to
// terminate: sim_init stores its first parameter, truncated, as the tick at which sim_step returns 0, and the state
// read back is the count of steps taken. Its text form:
//
//	(memory (export "memory") 1)
//	(global $heap (mut i32) (i32.const 1024)) (global $n (mut i32) (i32.const 0)) (global $stop (mut i32) (i32.const 0))
//	(func (export "alloc") (param i32) (result i32) global.get $heap  global.get $heap local.get 0 i32.add global.set $heap)
//	(func (export "sim_width") (result i32) i32.const 1)
//	(func (export "sim_init") (param f64 f64 f64 f64 f64) (result i32)
//	  local.get 0 i32.trunc_f64_s global.set $stop  i32.const 0 global.set $n  i32.const 0)
//	(func (export "sim_get") (param i32) (result i32) local.get 0 global.get $n f64.convert_i32_s f64.store  i32.const 0)
//	(func (export "sim_free"))
//	(func (export "sim_step") (param f64 i32) (result i32)
//	  global.get $n i32.const 1 i32.add global.set $n  global.get $n global.get $stop i32.lt_s)
func stoppingPlant() []byte {
	uleb := func(n int) []byte {
		var b []byte
		for {
			c := byte(n & 0x7f)
			n >>= 7
			if n != 0 {
				c |= 0x80
			}
			b = append(b, c)
			if n == 0 {
				return b
			}
		}
	}
	vec := func(items ...[]byte) []byte {
		out := uleb(len(items))
		for _, it := range items {
			out = append(out, it...)
		}
		return out
	}
	section := func(id byte, payload []byte) []byte {
		return append(append([]byte{id}, uleb(len(payload))...), payload...)
	}
	name := func(s string) []byte { return append(uleb(len(s)), s...) }
	body := func(code ...byte) []byte {
		b := append([]byte{0x00}, code...) // no locals
		b = append(b, 0x0b)
		return append(uleb(len(b)), b...)
	}
	const (
		i32, f64                 = 0x7f, 0x7c
		globalGet, globalSet     = 0x23, 0x24
		localGet, i32Const       = 0x20, 0x41
		i32Add, i32LtS           = 0x6a, 0x48
		i32TruncF64S, f64ConvI32 = 0xaa, 0xb7
		f64Store                 = 0x39
	)
	types := vec(
		[]byte{0x60, 0x00, 0x01, i32},                          // 0: () -> i32
		[]byte{0x60, 0x01, i32, 0x01, i32},                     // 1: (i32) -> i32
		[]byte{0x60, 0x05, f64, f64, f64, f64, f64, 0x01, i32}, // 2: (f64 x5) -> i32
		[]byte{0x60, 0x00, 0x00},                               // 3: () -> ()
		[]byte{0x60, 0x02, f64, i32, 0x01, i32},                // 4: (f64, i32) -> i32
	)
	funcs := vec([]byte{1}, []byte{0}, []byte{2}, []byte{1}, []byte{3}, []byte{4})
	globals := vec(
		append([]byte{i32, 0x01, i32Const}, append(uleb(1024), 0x0b)...),
		[]byte{i32, 0x01, i32Const, 0x00, 0x0b},
		[]byte{i32, 0x01, i32Const, 0x00, 0x0b},
	)
	export := func(n string, kind, idx byte) []byte { return append(name(n), kind, idx) }
	exports := vec(export("memory", 2, 0), export("alloc", 0, 0), export("sim_width", 0, 1), export("sim_init", 0, 2),
		export("sim_get", 0, 3), export("sim_free", 0, 4), export("sim_step", 0, 5))
	code := vec(
		body(globalGet, 0, globalGet, 0, localGet, 0, i32Add, globalSet, 0),
		body(i32Const, 1),
		body(localGet, 0, i32TruncF64S, globalSet, 2, i32Const, 0, globalSet, 1, i32Const, 0),
		body(localGet, 0, globalGet, 1, f64ConvI32, f64Store, 0x03, 0x00, i32Const, 0),
		body(),
		body(globalGet, 1, i32Const, 1, i32Add, globalSet, 1, globalGet, 1, globalGet, 2, i32LtS),
	)
	m := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	m = append(m, section(1, types)...)
	m = append(m, section(3, funcs)...)
	m = append(m, section(5, vec([]byte{0x00, 0x01}))...)
	m = append(m, section(6, globals)...)
	m = append(m, section(7, exports)...)
	return append(m, section(10, code)...)
}

func TestDockerJudgeMarksARunThePlantEndedEarly(t *testing.T) {
	t.Parallel()
	heavyDockerTest(t)
	d := testDocker()
	d.ProjectImage = simProjectImage
	requireProjectImage(t, d)

	// The plant travels as base64 text and is decoded in the sandbox, so the request's files stay text.
	mkplant := `import { readFileSync, writeFileSync } from 'node:fs';
writeFileSync('stop.wasm', Buffer.from(readFileSync('stop.b64', 'utf8'), 'base64'));
`
	const planned = 10 // t_end 10 at h 1
	cases := []struct {
		name   string
		stopAt int  // the tick whose step returns 0
		ticks  int  // the ticks the trajectory holds
		early  bool // the summary carries the mark
	}{
		{"stops at tick 3 of 10", 3, 3, true},
		{"stops at the last tick", planned, planned, false},
		{"never stops", 1000, planned, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res, err := d.RunProject(context.Background(), ProjectRequest{
				Files: []File{
					{Path: "controller.js", Content: zeroController},
					{Path: "mkplant.mjs", Content: mkplant},
					{Path: "stop.b64", Content: base64.StdEncoding.EncodeToString(stoppingPlant())},
					scenarioFile(float64(c.stopAt), 0, 0),
				},
				Steps: []string{
					"node mkplant.mjs",
					"node --no-warnings /oracle/judge.mjs controller.js stop.wasm scenario.txt 1 " + strconv.Itoa(planned) + " trajectory.bin",
				},
				Artifacts: []string{"trajectory.bin"},
			})
			if err != nil {
				t.Fatalf("RunProject: %v", err)
			}
			if res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 2 || res.Steps[1].ExitCode != 0 {
				t.Fatalf("outcome=%s steps=%+v; want both steps to exit 0", res.Outcome, res.Steps)
			}
			var v struct {
				Fingerprint string          `json:"fingerprint"`
				Ticks       int             `json:"ticks"`
				EndedEarly  json.RawMessage `json:"ended_early"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(res.Steps[1].Stdout)), &v); err != nil {
				t.Fatalf("summary %q: %v", res.Steps[1].Stdout, err)
			}
			if len(res.Artifacts) != 1 {
				t.Fatalf("artifacts %+v; want the trajectory", res.Artifacts)
			}
			sum := sha256.Sum256(res.Artifacts[0].Content)
			if hex.EncodeToString(sum[:]) != v.Fingerprint || len(res.Artifacts[0].Content) != c.ticks*2*8 {
				t.Fatalf("trajectory of %d bytes hashing to %x, summary %+v; want %d ticks fingerprinted",
					len(res.Artifacts[0].Content), sum, v, c.ticks)
			}
			if v.Ticks != c.ticks {
				t.Fatalf("summary ticks %d; want %d", v.Ticks, c.ticks)
			}
			switch {
			case c.early && string(v.EndedEarly) != `{"planned":10}`:
				t.Fatalf("summary %s; want ended_early {\"planned\":10}", res.Steps[1].Stdout)
			case !c.early && v.EndedEarly != nil:
				t.Fatalf("summary %s; want no ended_early on a full run", res.Steps[1].Stdout)
			}
		})
	}
}
