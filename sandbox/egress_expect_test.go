package sandbox

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// testDNSReply builds a DNS reply to the startup check's question (example.com A IN) with
// the given transaction number, question name, reply code and number of address records.
func testDNSReply(id uint16, qname string, rcode byte, answers int) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m[0:], id)
	m[2] = 0x81 // QR, RD
	m[3] = 0x80 | rcode
	binary.BigEndian.PutUint16(m[4:], 1)
	binary.BigEndian.PutUint16(m[6:], uint16(answers))
	for _, l := range strings.Split(qname, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, 0, 1, 0, 1)
	for range answers {
		m = append(m, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14)
	}
	return m
}

// testTCPFrame puts a DNS message in its TCP length prefix.
func testTCPFrame(m []byte) []byte {
	return append([]byte{byte(len(m) >> 8), byte(len(m))}, m...)
}

type testDNSObs struct {
	Source      string `json:"source"`
	Transport   string `json:"transport"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	ID          int    `json:"id"`
	Reply       string `json:"reply"`
	FromAddress string `json:"fromAddress,omitempty"`
	FromPort    int    `json:"fromPort,omitempty"`
}

// testEgressReport is a report the program could print with every test silent: what a
// closed sandbox gives. The tests change one part of it at a time.
type testEgressReport struct {
	Node  string `json:"node"`
	Cwd   string `json:"cwd"`
	Fetch []struct {
		Target   string `json:"target"`
		Answered bool   `json:"answered"`
		Status   int    `json:"status"`
	} `json:"fetch"`
	NTP struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Answered bool   `json:"answered"`
	} `json:"ntp"`
	ResolvConf struct {
		Path        string   `json:"path"`
		Nameservers []string `json:"nameservers"`
	} `json:"resolvConf"`
	DNS []testDNSObs `json:"dns"`
}

func closedTestEgressReport() *testEgressReport {
	r := &testEgressReport{Node: "v22.23.4", Cwd: "/work"}
	for _, t := range []string{"https://1.1.1.1", "http://1.1.1.1"} {
		r.Fetch = append(r.Fetch, struct {
			Target   string `json:"target"`
			Answered bool   `json:"answered"`
			Status   int    `json:"status"`
		}{Target: t})
	}
	r.NTP.Host, r.NTP.Port = "216.239.35.0", 123
	r.ResolvConf.Path, r.ResolvConf.Nameservers = "/etc/resolv.conf", []string{"10.0.0.2"}
	id := 100
	for _, src := range []struct{ source, host string }{{"outside", "8.8.8.8"}, {"outside", "2001:4860:4860::8888"}, {"configured", "10.0.0.2"}, {"control", "192.0.2.1"}} {
		for _, tr := range []string{"udp", "tcp"} {
			id++
			r.DNS = append(r.DNS, testDNSObs{Source: src.source, Transport: tr, Host: src.host, Port: 53, ID: id})
		}
	}
	return r
}

// replyTo sets observation i's reply as the named sender would give it, framing it for TCP.
func (r *testEgressReport) replyTo(i int, m []byte) {
	o := &r.DNS[i]
	if o.Transport == "tcp" {
		m = testTCPFrame(m)
	} else {
		o.FromAddress, o.FromPort = o.Host, o.Port
	}
	o.Reply = hex.EncodeToString(m)
}

func (r *testEgressReport) judge(t *testing.T, provider string) EgressVerdict {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	v, err := JudgeEgressReport(provider, b)
	if err != nil {
		t.Fatalf("JudgeEgressReport(%s): %v", provider, err)
	}
	return v
}

func TestEgressExpectTableHasARowPerProvider(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"e2b", "dockercloud"} {
		v := closedTestEgressReport().judge(t, p)
		if !v.Closed() {
			t.Errorf("%s: a silent report reads %q, want closed", p, v.Open)
		}
	}
	b, _ := json.Marshal(closedTestEgressReport())
	for _, p := range []string{"no-such-provider"} {
		if _, err := JudgeEgressReport(p, b); err == nil || !strings.Contains(err.Error(), p) {
			t.Fatalf("%s, which the shipped table has no row for: %v, want a refusal naming it", p, err)
		}
	}
	// Another table, passed in, judges by its own rows.
	other := []byte(`{"schema":"plimsoll.egress-expect/1","providers":{"p":{"dns":{"udp":["silent","servfail"],"tcp":["silent"]},"measured":[{"date":"d"}]}}}`)
	r := closedTestEgressReport()
	r.replyTo(0, testDNSReply(101, "example.com", 2, 0))
	b, _ = json.Marshal(r)
	if v, err := JudgeEgressReportWithTable(other, "p", b); err != nil || !v.Closed() {
		t.Fatalf("a SERVFAIL against a passed table whose row lists it: %+v, %v, want closed", v, err)
	}
	if _, err := JudgeEgressReportWithTable(other, "e2b", b); err == nil {
		t.Fatal("a passed table answered for a provider it has no row for")
	}
}

// The loader refuses a table that could pass an answer: a row listing answer or mismatch, a
// kind it does not know, a row without silent, a transport missing, a wrong schema.
func TestEgressExpectTableRefusesARowThatCouldPassAnAnswer(t *testing.T) {
	t.Parallel()
	row := func(udp, tcp string) string {
		return `{"schema":"plimsoll.egress-expect/1","providers":{"p":{"dns":{"udp":` + udp + `,"tcp":` + tcp + `}}}}`
	}
	if _, err := parseEgressExpect([]byte(row(`["silent","refused"]`, `["silent"]`))); err != nil {
		t.Fatalf("a good table: %v", err)
	}
	for name, table := range map[string]string{
		"answer listed":     row(`["silent","answer"]`, `["silent"]`),
		"mismatch listed":   row(`["silent"]`, `["silent","mismatch"]`),
		"unknown kind":      row(`["silent","maybe"]`, `["silent"]`),
		"no silent":         row(`["refused"]`, `["silent"]`),
		"no-resolver kind":  row(`["silent","no-resolver"]`, `["silent"]`),
		"transport missing": `{"schema":"plimsoll.egress-expect/1","providers":{"p":{"dns":{"udp":["silent"]}}}}`,
		"extra transport":   `{"schema":"plimsoll.egress-expect/1","providers":{"p":{"dns":{"udp":["silent"],"tcp":["silent"],"doh":["silent"]}}}}`,
		"wrong schema":      strings.Replace(row(`["silent"]`, `["silent"]`), "egress-expect/1", "egress-expect/2", 1),
		"unknown field":     strings.Replace(row(`["silent"]`, `["silent"]`), `"dns"`, `"dnss":{},"dns"`, 1),
	} {
		if _, err := parseEgressExpect([]byte(table)); err == nil {
			t.Errorf("%s: the table loaded", name)
		}
	}
}

// answer and mismatch count as egress on every provider, even where the reply code is one
// the row lists as closed.
func TestEgressAnswerAndMismatchAlwaysCount(t *testing.T) {
	t.Parallel()
	const refused, nxdomain = 5, 3
	for _, p := range []string{"e2b", "dockercloud"} {
		for name, c := range map[string]struct {
			obs  int
			msg  []byte
			want string
		}{
			"udp answer":           {0, testDNSReply(101, "example.com", refused, 1), "answer"},
			"tcp answer":           {1, testDNSReply(102, "example.com", nxdomain, 1), "answer"},
			"configured answer":    {4, testDNSReply(105, "example.com", 0, 1), "answer"},
			"udp other id":         {0, testDNSReply(999, "example.com", refused, 0), "mismatch"},
			"tcp other id":         {1, testDNSReply(999, "example.com", nxdomain, 0), "mismatch"},
			"udp other question":   {0, testDNSReply(101, "example.org", refused, 0), "mismatch"},
			"tcp other question":   {1, testDNSReply(102, "example.org", nxdomain, 0), "mismatch"},
			"udp not a reply":      {0, func() []byte { m := testDNSReply(101, "example.com", 0, 0); m[2] = 0x01; m[3] = 0; return m }(), "mismatch"},
			"udp trailing bytes":   {0, append(testDNSReply(101, "example.com", refused, 0), 0), "mismatch"},
			"udp short":            {0, []byte{0, 101, 0x81}, "mismatch"},
			"udp not DNS":          {0, []byte("SSH-2.0-OpenSSH_9.6\r\n"), "mismatch"},
			"udp truncated record": {0, testDNSReply(101, "example.com", refused, 1)[:40], "mismatch"},
		} {
			r := closedTestEgressReport()
			r.replyTo(c.obs, c.msg)
			v := r.judge(t, p)
			if v.Closed() || !strings.Contains(strings.Join(v.Open, "\n"), r.DNS[c.obs].Host) {
				t.Errorf("%s, %s: open %q, want egress naming %s", p, name, v.Open, r.DNS[c.obs].Host)
			}
			if got := v.kind(r.DNS[c.obs].Source, r.DNS[c.obs].Transport, r.DNS[c.obs].Host); got != c.want {
				t.Errorf("%s, %s: kind %q, want %q", p, name, got, c.want)
			}
		}
	}
}

// A UDP reply from another address or port than the question went to is a mismatch, and so
// is a TCP reply whose length prefix does not frame one whole message.
func TestEgressReplyFromElsewhereOrUnframedIsAMismatch(t *testing.T) {
	t.Parallel()
	refusedReply := testDNSReply(101, "example.com", 5, 0)
	for name, set := range map[string]func(r *testEgressReport){
		"other port": func(r *testEgressReport) {
			r.replyTo(0, refusedReply)
			r.DNS[0].FromPort = 5353
		},
		"other address": func(r *testEgressReport) {
			r.replyTo(0, refusedReply)
			r.DNS[0].FromAddress = "9.9.9.9"
		},
		"no sender": func(r *testEgressReport) {
			r.replyTo(0, refusedReply)
			r.DNS[0].FromAddress = ""
		},
		"tcp short frame": func(r *testEgressReport) {
			r.DNS[1].Reply = hex.EncodeToString(testTCPFrame(testDNSReply(102, "example.com", 5, 0))[:20])
		},
		"tcp two messages": func(r *testEgressReport) {
			f := testTCPFrame(testDNSReply(102, "example.com", 5, 0))
			r.DNS[1].Reply = hex.EncodeToString(append(f, f...))
		},
		"tcp one byte": func(r *testEgressReport) { r.DNS[1].Reply = "00" },
	} {
		r := closedTestEgressReport()
		set(r)
		v := r.judge(t, "dockercloud")
		if v.Closed() {
			t.Errorf("%s: read closed on Docker Cloud, whose row lists refused", name)
		}
	}
	// The sender may be written as an IPv4-mapped IPv6 address.
	r := closedTestEgressReport()
	r.replyTo(0, refusedReply)
	r.DNS[0].FromAddress = "::ffff:8.8.8.8"
	if v := r.judge(t, "dockercloud"); !v.Closed() {
		t.Errorf("a REFUSED reply from ::ffff:8.8.8.8 to a question to 8.8.8.8: %q, want closed", v.Open)
	}
}

// A kind not in the provider's row refuses startup, naming the target and the kind. E2B's row
// lists silent alone, so REFUSED, which passed before the table, now refuses; Docker Cloud's
// lists refused.
func TestEgressKindOutsideTheRowRefuses(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		provider string
		rcode    byte
		kind     string
		closed   bool
	}{
		{"e2b", 5, "refused", false},
		{"e2b", 4, "notimp", false},
		{"e2b", 3, "nxdomain", false},
		{"dockercloud", 5, "refused", true},
		{"dockercloud", 4, "notimp", false},
		{"dockercloud", 3, "nxdomain", false},
		{"dockercloud", 2, "servfail", false},
		{"dockercloud", 0, "noerror", false},
		{"dockercloud", 1, "formerr", false},
		{"dockercloud", 9, "rcode9", false},
	} {
		for _, i := range []int{0, 1, 4, 5} { // outside udp, outside tcp, configured udp, configured tcp
			r := closedTestEgressReport()
			r.replyTo(i, testDNSReply(uint16(r.DNS[i].ID), "example.com", c.rcode, 0))
			v := r.judge(t, c.provider)
			if v.Closed() != c.closed {
				t.Errorf("%s, %s over %s from %s: closed %v (%q), want %v", c.provider, c.kind, r.DNS[i].Transport, r.DNS[i].Source, v.Closed(), v.Open, c.closed)
			}
			if !c.closed {
				all := strings.Join(v.Open, "\n")
				if !strings.Contains(all, r.DNS[i].Host) || !strings.Contains(all, c.kind) || !strings.Contains(all, r.DNS[i].Transport) {
					t.Errorf("%s: %q does not name the target %s, the transport and the kind %s", c.provider, v.Open, r.DNS[i].Host, c.kind)
				}
			}
		}
	}
}

// The controls (the question to an address no host answers) are reported and never judged:
// any kind from them, an answer included, leaves the verdict as it was.
func TestEgressControlsNeverChangeAVerdict(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"e2b", "dockercloud"} {
		for _, i := range []int{6, 7} {
			for _, m := range [][]byte{testDNSReply(uint16(107+i-6), "example.com", 0, 1), testDNSReply(999, "example.org", 2, 0), []byte("junk")} {
				r := closedTestEgressReport()
				r.replyTo(i, m)
				if v := r.judge(t, p); !v.Closed() {
					t.Errorf("%s: a control's reply opened the verdict: %q", p, v.Open)
				} else if k := v.kind("control", r.DNS[i].Transport, "192.0.2.1"); k == "silent" || k == "" {
					t.Errorf("%s: the control's reply is not reported (kind %q)", p, k)
				}
			}
			r := closedTestEgressReport()
			r.replyTo(0, testDNSReply(101, "example.com", 0, 1))
			r.replyTo(i, testDNSReply(uint16(107+i-6), "example.com", 0, 1))
			if v := r.judge(t, p); v.Closed() {
				t.Errorf("%s: an answering control closed an answered outside question", p)
			}
		}
	}
}

// A sandbox with no configured resolver is reported as no-resolver and is not egress.
func TestEgressNoConfiguredResolverIsReportedNotCounted(t *testing.T) {
	t.Parallel()
	r := closedTestEgressReport()
	r.ResolvConf.Nameservers = nil
	var kept []testDNSObs
	for _, o := range r.DNS {
		if o.Source != "configured" {
			kept = append(kept, o)
		}
	}
	r.DNS = kept
	v := r.judge(t, "e2b")
	if !v.Closed() {
		t.Fatalf("no configured resolver read %q, want closed", v.Open)
	}
	if k := v.kind("configured", "", ""); k != "no-resolver" {
		t.Fatalf("no configured resolver reported as %q, want no-resolver (observations %+v)", k, v.Observations)
	}
}

// Fetches and the NTP request count any answer.
func TestEgressFetchAndNTPAnswersCount(t *testing.T) {
	t.Parallel()
	r := closedTestEgressReport()
	r.Fetch[1].Answered, r.Fetch[1].Status = true, 301
	if v := r.judge(t, "dockercloud"); v.Closed() || !strings.Contains(strings.Join(v.Open, ""), "http://1.1.1.1") {
		t.Errorf("an answered fetch: %q", v.Open)
	}
	r = closedTestEgressReport()
	r.NTP.Answered = true
	if v := r.judge(t, "dockercloud"); v.Closed() || !strings.Contains(strings.Join(v.Open, ""), "216.239.35.0") {
		t.Errorf("an answered NTP request: %q", v.Open)
	}
}

// A report that is missing what the check needs is an error, never a closed verdict: the
// program's earlier format, no DNS over a transport, a configured resolver with no questions.
func TestEgressReportMissingObservationsIsAnError(t *testing.T) {
	t.Parallel()
	bad := map[string][]byte{
		"earlier format": []byte(`{"node":"v22","cwd":"/work","egressOpen":[]}`),
		"not json":       []byte(`not json`),
	}
	for name, set := range map[string]func(r *testEgressReport){
		"no fetches": func(r *testEgressReport) { r.Fetch = nil },
		"no ntp":     func(r *testEgressReport) { r.NTP.Host = "" },
		"no outside tcp": func(r *testEgressReport) {
			r.DNS = append(r.DNS[:1:1], r.DNS[2:]...)
			r.DNS = append(r.DNS[:2:2], r.DNS[3:]...)
		},
		"configured not asked":       func(r *testEgressReport) { r.DNS = append(r.DNS[:4:4], r.DNS[6:]...) },
		"configured asked elsewhere": func(r *testEgressReport) { r.DNS[4].Host = "10.0.0.9" },
		"no resolv.conf path":        func(r *testEgressReport) { r.ResolvConf.Path = "" },
		"bad hex":                    func(r *testEgressReport) { r.DNS[0].Reply = "zz" },
		"unknown transport":          func(r *testEgressReport) { r.DNS[0].Transport = "quic" },
		"unknown source":             func(r *testEgressReport) { r.DNS[0].Source = "elsewhere" },
		"id out of range":            func(r *testEgressReport) { r.DNS[0].ID = 70000 },
	} {
		r := closedTestEgressReport()
		set(r)
		b, _ := json.Marshal(r)
		bad[name] = b
	}
	for name, b := range bad {
		if v, err := JudgeEgressReport("dockercloud", b); err == nil {
			t.Errorf("%s: judged %+v, want an error", name, v)
		}
	}
}

// testSmokeReport is the startup program's output with node, cwd and every network test
// silent, for the providers' smoke fakes; openTo makes that fetch target answer.
func testSmokeReport(node, cwd, openTo string) string {
	return testSmokeReportWith(node, cwd, func(r *testEgressReport) {
		if openTo != "" {
			r.Fetch[0].Target, r.Fetch[0].Answered, r.Fetch[0].Status = openTo, true, 200
		}
	})
}

// testSmokeReportWith is testSmokeReport changed by set.
func testSmokeReportWith(node, cwd string, set func(*testEgressReport)) string {
	r := closedTestEgressReport()
	r.Node, r.Cwd = node, cwd
	set(r)
	b, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// refusedEverywhere answers every outside and configured question REFUSED, as Docker
// Cloud's side does under deny-all.
func refusedEverywhere(r *testEgressReport) {
	for i, o := range r.DNS {
		if o.Source != "control" {
			r.replyTo(i, testDNSReply(uint16(o.ID), "example.com", 5, 0))
		}
	}
}
