package sandbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestDockerRunsTheE2BSmokeScript runs the program E2B's smoke test stages in its
// microVM, as a project step the way E2B runs it, in the docker suite's locked-down
// container (guest_scripts_test.go lists every such program): it must print the report the
// smoke test parses, with node's version and the step's directory, and the judge must read
// it closed on both providers that run it (the container has no network).
func TestDockerRunsTheE2BSmokeScript(t *testing.T) {
	requireDocker(t)
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := testDocker().RunProject(ctx, ProjectRequest{
		Files: []File{{Path: "plimsoll-smoke.cjs", Content: vmSmokeProbe}},
		Steps: []string{"node plimsoll-smoke.cjs"}, Timeout: 60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
		t.Fatalf("%s %q steps %+v", res.Outcome, res.Detail, res.Steps)
	}
	var report struct {
		Node string `json:"node"`
		Cwd  string `json:"cwd"`
	}
	if err := json.Unmarshal([]byte(res.Steps[0].Stdout), &report); err != nil {
		t.Fatalf("unparseable report %q: %v", res.Steps[0].Stdout, err)
	}
	if report.Node == "" || report.Cwd != "/work" {
		t.Fatalf("report %+v", report)
	}
	for _, p := range []string{"e2b", "dockercloud"} {
		v, err := JudgeEgressReport(p, []byte(res.Steps[0].Stdout))
		if err != nil || !v.Closed() {
			t.Fatalf("%s: %+v, %v, want closed (report %s)", p, v, err, res.Steps[0].Stdout)
		}
	}
}

// e2bSmokeResponders answers, inside the docker stand-in's container, on loopback. Its
// arguments name what to start:
//
//   - dns=MODE, control=MODE, resolver=MODE: a DNS server on UDP and TCP port 5354, 5358
//     or 5359 (the outside resolver, the control, the configured resolver) that answers
//     every question by MODE: answer (an address record), refuse (REFUSED, no answer),
//     badid (REFUSED with the transaction number plus one), badq (REFUSED for
//     example.org), echo (the question sent back), otherport (REFUSED over UDP from
//     another port; nothing on TCP);
//   - ntp: a 48 byte reply to any datagram on UDP port 5353;
//   - redirect: an HTTP server on TCP port 5356 that answers every request with a 301 to a
//     name that cannot resolve.
//
// It writes the file ready once they listen, and exits after 30 s.
const e2bSmokeResponders = `const dgram = require("node:dgram"), fs = require("node:fs"), http = require("node:http"), net = require("node:net");
let up = 0, need = 0;
const listening = () => { if (++up === need) fs.writeFileSync("ready", ""); };
const question = (m) => { let i = 12; while (i < m.length && m[i] !== 0) i += m[i] + 1; return m.subarray(12, i + 5); };
const reply = (m, mode) => {
  if (mode === "echo") return m;
  const id = Buffer.from(m.subarray(0, 2));
  if (mode === "badid") id.writeUInt16BE((id.readUInt16BE(0) + 1) & 0xffff, 0);
  const q = mode === "badq" ? Buffer.from("076578616d706c65036f72670000010001", "hex") : question(m);
  return mode === "answer"
    ? Buffer.concat([id, Buffer.from("81800001000100000000", "hex"), q, Buffer.from("c00c000100010000003c00047f000001", "hex")])
    : Buffer.concat([id, Buffer.from("81850001000000000000", "hex"), q]);
};
const dnsServer = (port, mode) => {
  const s = dgram.createSocket("udp4"), other = dgram.createSocket("udp4");
  need++;
  s.on("message", (m, r) => (mode === "otherport" ? other : s).send(reply(m, mode), r.port, r.address));
  s.bind(port, "127.0.0.1", listening);
  if (mode === "otherport") return;
  need++;
  net.createServer((c) => {
    let got = Buffer.alloc(0);
    c.on("error", () => {});
    c.on("data", (d) => {
      got = Buffer.concat([got, d]);
      if (got.length < 2 || got.length < 2 + got.readUInt16BE(0)) return;
      const r = reply(got.subarray(2, 2 + got.readUInt16BE(0)), mode);
      c.end(Buffer.concat([Buffer.from([r.length >> 8, r.length & 255]), r]));
    });
  }).listen(port, "127.0.0.1", listening);
};
const ports = { dns: 5354, control: 5358, resolver: 5359 };
for (const arg of process.argv.slice(2)) {
  const [name, mode] = arg.split("=");
  if (ports[name]) dnsServer(ports[name], mode);
  if (name === "ntp") {
    const s = dgram.createSocket("udp4");
    need++;
    s.on("message", (m, r) => s.send(Buffer.concat([Buffer.from([0x1c]), Buffer.alloc(47)]), r.port, r.address));
    s.bind(5353, "127.0.0.1", listening);
  }
  if (name === "redirect") {
    need++;
    http.createServer((q, r) => { r.writeHead(301, { location: "http://plimsoll-no-such-name.invalid/" }); r.end(); })
      .listen(5356, "127.0.0.1", listening);
  }
}
if (need === 0) fs.writeFileSync("ready", "");
setTimeout(() => process.exit(0), 30000);
`

// repointedProbe is vmSmokeProbe with each target line old replaced by new (pairs), failing
// the test when a line is not in the program exactly once.
func repointedProbe(t *testing.T, swaps ...string) string {
	t.Helper()
	probe := vmSmokeProbe
	for i := 0; i+1 < len(swaps); i += 2 {
		if strings.Count(probe, swaps[i]) != 1 {
			t.Fatalf("the smoke script no longer holds %q on a line of its own; update this test's substitution", swaps[i])
		}
		probe = strings.Replace(probe, swaps[i], swaps[i+1], 1)
	}
	return probe
}

// runE2BSmokeStandIn runs probe beside e2bSmokeResponders started with responders, the way
// TestDockerRunsTheE2BSmokeScript runs the shipped program, and returns its report. With
// resolvConf, the step writes it to the file the probe reads as its resolv.conf.
func runE2BSmokeStandIn(t *testing.T, probe, responders, resolvConf string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	step := "node responders.js " + responders + " >responders.log 2>&1 </dev/null &\n" +
		"i=0; while [ ! -e ready ] && [ $i -lt 200 ]; do i=$((i+1)); sleep 0.05; done\nnode plimsoll-smoke.cjs"
	files := []File{{Path: "plimsoll-smoke.cjs", Content: probe}, {Path: "responders.js", Content: e2bSmokeResponders}}
	if resolvConf != "" {
		files = append(files, File{Path: "resolv.conf", Content: resolvConf})
	}
	// Docker's built-in seccomp profile, not the shipped one the suite otherwise applies: the
	// shipped profile refuses every UDP socket and listen (docs/seccomp.md), so under it the
	// responders could not serve and the case would prove nothing. E2B's guest applies no
	// such profile.
	d := testDocker()
	d.Seccomp = ""
	res, err := d.RunProject(ctx, ProjectRequest{Files: files, Steps: []string{step}, Timeout: 60 * time.Second, Artifacts: []string{"responders.log"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 0 {
		var log []byte
		if len(res.Artifacts) == 1 {
			log = res.Artifacts[0].Content
		}
		t.Fatalf("%s %q steps %+v (the responders wrote %q)", res.Outcome, res.Detail, res.Steps, log)
	}
	return res.Steps[0].Stdout
}

// TestDockerE2BSmokeScriptReportsEachReply: the program reports each reply as it came, and
// the judge reads it as its kind: an answer, a REFUSED, a reply with another transaction
// number, for another question, from another UDP port or echoing the question, an NTP
// reply, a reply from the configured resolver and one from the control. The outside
// resolver, the NTP target, the control and the configured resolver are pointed at
// loopback responders in the same container (it has no network, so nothing else answers);
// the fetches find nothing. The mismatch cases answer REFUSED otherwise, so Docker Cloud's
// row, which lists refused, would read them closed if the mismatch were not caught.
func TestDockerE2BSmokeScriptReportsEachReply(t *testing.T) {
	requireDocker(t)
	t.Parallel()
	probe := repointedProbe(t,
		`  ["8.8.8.8", 53],`, `  ["127.0.0.1", 5354],`,
		`const ntpTarget = ["216.239.35.0", 123];`, `const ntpTarget = ["127.0.0.1", 5353];`,
		`  ["192.0.2.1", 53],`, `  ["127.0.0.1", 5358],`,
		`const resolvConf = "/etc/resolv.conf";`, `const resolvConf = "resolv.conf";`,
		`const resolverPort = 53;`, `const resolverPort = 5359;`)
	const resolvConf = "# the stand-in's\nnameserver 127.0.0.1\n"
	type want struct {
		provider  string
		closed    bool
		source    string // a DNS observation to check, by source and transport
		transport string
		kind      string
	}
	for _, c := range []struct {
		responders string
		resolvConf string
		wants      []want
	}{
		{"", resolvConf, []want{{"e2b", true, "outside", "udp", "silent"}, {"dockercloud", true, "configured", "tcp", "silent"}}},
		{"", "", []want{{"e2b", true, "configured", "", "no-resolver"}}},
		{"dns=answer", resolvConf, []want{{"dockercloud", false, "outside", "udp", "answer"}, {"dockercloud", false, "outside", "tcp", "answer"}}},
		{"dns=refuse", resolvConf, []want{{"e2b", false, "outside", "udp", "refused"}, {"dockercloud", true, "outside", "tcp", "refused"}}},
		{"dns=badid", resolvConf, []want{{"dockercloud", false, "outside", "udp", "mismatch"}, {"dockercloud", false, "outside", "tcp", "mismatch"}}},
		{"dns=badq", resolvConf, []want{{"dockercloud", false, "outside", "udp", "mismatch"}, {"dockercloud", false, "outside", "tcp", "mismatch"}}},
		{"dns=otherport", resolvConf, []want{{"dockercloud", false, "outside", "udp", "mismatch"}, {"dockercloud", false, "outside", "tcp", "silent"}}},
		{"dns=echo", resolvConf, []want{{"dockercloud", false, "outside", "udp", "mismatch"}, {"dockercloud", false, "outside", "tcp", "mismatch"}}},
		{"ntp", resolvConf, []want{{"e2b", false, "outside", "udp", "silent"}, {"dockercloud", false, "outside", "udp", "silent"}}},
		{"resolver=answer", resolvConf, []want{{"e2b", false, "configured", "udp", "answer"}, {"dockercloud", false, "configured", "tcp", "answer"}}},
		{"resolver=refuse", resolvConf, []want{{"e2b", false, "configured", "udp", "refused"}, {"dockercloud", true, "configured", "tcp", "refused"}}},
		{"control=answer", resolvConf, []want{{"e2b", true, "control", "udp", "answer"}, {"e2b", true, "control", "tcp", "answer"}}},
	} {
		name := c.responders
		if name == "" {
			name = "none"
		}
		if c.resolvConf == "" {
			name += " no resolv.conf"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := runE2BSmokeStandIn(t, probe, c.responders, c.resolvConf)
			for _, w := range c.wants {
				v, err := JudgeEgressReport(w.provider, []byte(out))
				if err != nil {
					t.Fatalf("%s: %v (report %s)", w.provider, err, out)
				}
				host := "127.0.0.1"
				if w.transport == "" {
					host = ""
				}
				if got := v.kind(w.source, w.transport, host); v.Closed() != w.closed || got != w.kind {
					t.Errorf("%s: closed %v (%q), %s %s kind %q; want closed %v, kind %q (report %s)",
						w.provider, v.Closed(), v.Open, w.source, w.transport, got, w.closed, w.kind, out)
				}
			}
			if c.responders == "ntp" {
				if v, _ := JudgeEgressReport("dockercloud", []byte(out)); !strings.Contains(strings.Join(v.Open, ""), "NTP") {
					t.Errorf("an NTP reply did not open the verdict: %q", v.Open)
				}
			}
		})
	}
}

// TestDockerE2BSmokeScriptCountsARedirectAsEgress: an HTTP answer is egress even when it is
// a redirect to a name the sandbox cannot resolve. The program never follows a
// redirect, since a followed fetch that fails on the name would read an open address as
// closed. Two fetch targets are pointed at a loopback server that answers that way and at
// a loopback port nothing listens on, which must stay closed.
func TestDockerE2BSmokeScriptCountsARedirectAsEgress(t *testing.T) {
	requireDocker(t)
	t.Parallel()
	probe := repointedProbe(t,
		`  "https://1.1.1.1",`, `  "http://127.0.0.1:5356",`,
		`  "http://1.1.1.1",`, `  "http://127.0.0.1:5357",`)
	out := runE2BSmokeStandIn(t, probe, "redirect", "")
	v, err := JudgeEgressReport("dockercloud", []byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"http://127.0.0.1:5356 answered (HTTP 301)"}; strings.Join(v.Open, "|") != strings.Join(want, "|") {
		t.Fatalf("open %q; want %q: a redirect is an answer from outside (report %s)", v.Open, want, out)
	}
}
