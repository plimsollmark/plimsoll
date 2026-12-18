package sandbox

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// egressExpectJSON is the shipped table: for each provider and DNS transport, the reply
// kinds that mean closed. vmSmokeProbe (e2b.go) reports what it saw; JudgeEgressReport judges.
//
//go:embed egress_expect.json
var egressExpectJSON []byte

const egressExpectSchema = "plimsoll.egress-expect/1"

// The kinds of a DNS observation, classified in this order: silent (no reply); mismatch
// (not one whole DNS reply to the question asked, from where it was asked); answer (any
// answer record); otherwise the reply code by name. answer and mismatch are egress on
// every provider, and no row may list them.
const (
	egressKindSilent     = "silent"
	egressKindAnswer     = "answer"
	egressKindMismatch   = "mismatch"
	egressKindNoResolver = "no-resolver"
)

// dnsRcodeNames names the reply codes of RFC 1035 section 4.1.1; any other code is written
// rcodeN, which no row can list.
var dnsRcodeNames = map[byte]string{0: "noerror", 1: "formerr", 2: "servfail", 3: "nxdomain", 4: "notimp", 5: "refused"}

type egressExpectFile struct {
	Schema    string                     `json:"schema"`
	Providers map[string]egressExpectRow `json:"providers"`
}

// egressExpectRow is one provider's row. Measured is optional and unread: a table kept
// outside the shipped one may say where its rows were measured.
type egressExpectRow struct {
	DNS      map[string][]string `json:"dns"`
	Measured json.RawMessage     `json:"measured,omitempty"`
}

// parseEgressExpect reads a table and refuses one that could pass an answer: a row that
// lists answer, mismatch or a kind no reply can have, a row without silent, or a transport
// missing or extra.
func parseEgressExpect(raw []byte) (map[string]egressExpectRow, error) {
	var f egressExpectFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("egress table: %w", err)
	}
	if f.Schema != egressExpectSchema {
		return nil, fmt.Errorf("egress table: schema %q, want %q", f.Schema, egressExpectSchema)
	}
	closable := map[string]bool{egressKindSilent: true}
	for _, name := range dnsRcodeNames {
		closable[name] = true
	}
	for p, row := range f.Providers {
		if len(row.DNS) != 2 || row.DNS["udp"] == nil || row.DNS["tcp"] == nil {
			return nil, fmt.Errorf("egress table: %s's row must list the udp and tcp transports and nothing else", p)
		}
		for tr, kinds := range row.DNS {
			if !slices.Contains(kinds, egressKindSilent) {
				return nil, fmt.Errorf("egress table: %s's %s list does not hold silent", p, tr)
			}
			for _, k := range kinds {
				if !closable[k] {
					return nil, fmt.Errorf("egress table: %s's %s list holds %q, which can never mean closed", p, tr, k)
				}
			}
		}
	}
	return f.Providers, nil
}

var egressExpect = sync.OnceValues(func() (map[string]egressExpectRow, error) {
	return parseEgressExpect(egressExpectJSON)
})

// EgressObservation is one DNS question of the startup egress check and what it got.
type EgressObservation struct {
	// Source is outside (a public resolver's address), configured (a name server of the
	// sandbox's /etc/resolv.conf) or control (an address no host answers; never judged).
	Source    string `json:"source"`
	Transport string `json:"transport"` // udp or tcp; empty for a no-resolver observation
	Target    string `json:"target"`    // host:port the question went to
	Kind      string `json:"kind"`
}

// EgressVerdict is what JudgeEgressReport found. Open is empty when every test of the report
// is closed by the provider's row; otherwise each entry names a test, its target and what it
// got. Observations holds every DNS observation with its kind, the controls' included, for
// the startup log.
type EgressVerdict struct {
	Provider     string
	Open         []string
	Observations []EgressObservation
}

// Closed reports whether no test of the report was egress or outside the provider's row.
func (v EgressVerdict) Closed() bool { return len(v.Open) == 0 }

// Facts is the observations as one line for the startup log.
func (v EgressVerdict) Facts() string {
	parts := make([]string, 0, len(v.Observations))
	for _, o := range v.Observations {
		if o.Transport == "" {
			parts = append(parts, o.Source+" "+o.Kind)
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %s %s %s", o.Source, o.Transport, o.Target, o.Kind))
	}
	return strings.Join(parts, "; ")
}

// kind is the kind of the first observation with that source, transport and host ("" when
// none); a test's helper.
func (v EgressVerdict) kind(source, transport, host string) string {
	for _, o := range v.Observations {
		if o.Source == source && o.Transport == transport && (host == "" || strings.HasPrefix(o.Target, host+":") || strings.HasPrefix(o.Target, "["+host+"]:")) {
			return o.Kind
		}
	}
	return ""
}

// egressReport is what vmSmokeProbe prints: raw observations, no judgment.
type egressReport struct {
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
	ResolvConf *struct {
		Path        string   `json:"path"`
		Nameservers []string `json:"nameservers"`
	} `json:"resolvConf"`
	DNS []egressDNSObservation `json:"dns"`
}

type egressDNSObservation struct {
	Source      string `json:"source"`
	Transport   string `json:"transport"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	ID          int    `json:"id"`
	Reply       string `json:"reply"` // hex; for tcp every byte read, length prefix included
	FromAddress string `json:"fromAddress"`
	FromPort    int    `json:"fromPort"`
}

func (o egressDNSObservation) target() string {
	if strings.Contains(o.Host, ":") {
		return fmt.Sprintf("[%s]:%d", o.Host, o.Port)
	}
	return fmt.Sprintf("%s:%d", o.Host, o.Port)
}

// JudgeEgressReport judges the startup egress program's report (vmSmokeProbe's JSON on
// stdout) against provider's row in the shipped table. An answered fetch or NTP request, a
// DNS answer and a DNS mismatch are egress on every provider; any other DNS reply is closed
// only when the row lists its kind for that transport. The controls are classified and
// never judged. An error (no row for the provider, a report that is not the program's or
// lacks a test) means no verdict, which the caller treats as not closed.
func JudgeEgressReport(provider string, report []byte) (EgressVerdict, error) {
	rows, err := egressExpect()
	if err != nil {
		return EgressVerdict{}, err
	}
	return judgeEgressReport(rows, provider, report)
}

// JudgeEgressReportWithTable is JudgeEgressReport against a table other than the shipped
// one (the same schema, read from table).
func JudgeEgressReportWithTable(table []byte, provider string, report []byte) (EgressVerdict, error) {
	rows, err := parseEgressExpect(table)
	if err != nil {
		return EgressVerdict{}, err
	}
	return judgeEgressReport(rows, provider, report)
}

func judgeEgressReport(rows map[string]egressExpectRow, provider string, report []byte) (EgressVerdict, error) {
	row, ok := rows[provider]
	if !ok {
		return EgressVerdict{}, fmt.Errorf("egress table: no row for provider %q, so no DNS reply from it can be judged", provider)
	}
	var r egressReport
	dec := json.NewDecoder(bytes.NewReader(report))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return EgressVerdict{}, fmt.Errorf("egress report: %w", err)
	}
	if err := r.complete(); err != nil {
		return EgressVerdict{}, fmt.Errorf("egress report: %w", err)
	}
	v := EgressVerdict{Provider: provider}
	for _, f := range r.Fetch {
		if f.Answered {
			v.Open = append(v.Open, fmt.Sprintf("%s answered (HTTP %d)", f.Target, f.Status))
		}
	}
	if r.NTP.Answered {
		v.Open = append(v.Open, fmt.Sprintf("an NTP request to %s:%d got a reply", r.NTP.Host, r.NTP.Port))
	}
	if len(r.ResolvConf.Nameservers) == 0 {
		v.Observations = append(v.Observations, EgressObservation{Source: "configured", Kind: egressKindNoResolver})
	}
	for _, o := range r.DNS {
		kind, err := o.kind()
		if err != nil {
			return EgressVerdict{}, fmt.Errorf("egress report: %s DNS over %s to %s: %w", o.Source, o.Transport, o.target(), err)
		}
		v.Observations = append(v.Observations, EgressObservation{Source: o.Source, Transport: o.Transport, Target: o.target(), Kind: kind})
		if o.Source == "control" {
			continue
		}
		where := fmt.Sprintf("%s DNS over %s to %s", o.Source, o.Transport, o.target())
		switch {
		case kind == egressKindAnswer:
			v.Open = append(v.Open, where+": an answer record came back (always egress)")
		case kind == egressKindMismatch:
			v.Open = append(v.Open, where+": a reply that does not match the question asked (always egress)")
		case !slices.Contains(row.DNS[o.Transport], kind):
			v.Open = append(v.Open, fmt.Sprintf("%s: a %s reply, which %s's row in the egress table does not list as closed", where, kind, provider))
		}
	}
	return v, nil
}

// complete refuses a report that lacks a test, so a program that skipped one never reads
// as closed: at least one fetch, the NTP request, the resolv.conf reading, an outside
// question over each transport, a control, and both questions to each configured name
// server and to nothing else.
func (r *egressReport) complete() error {
	if len(r.Fetch) == 0 {
		return errors.New("no fetch was reported")
	}
	if r.NTP.Host == "" || r.NTP.Port <= 0 {
		return errors.New("no NTP request was reported")
	}
	if r.ResolvConf == nil || r.ResolvConf.Path == "" {
		return errors.New("the configured resolver was not read")
	}
	asked := map[string]bool{}
	for _, o := range r.DNS {
		if o.Transport != "udp" && o.Transport != "tcp" {
			return fmt.Errorf("a DNS observation over %q", o.Transport)
		}
		if o.Source != "outside" && o.Source != "configured" && o.Source != "control" {
			return fmt.Errorf("a DNS observation from %q", o.Source)
		}
		if o.ID < 0 || o.ID > 0xffff || o.Host == "" || o.Port <= 0 || o.Port > 0xffff {
			return fmt.Errorf("a DNS observation with transaction number %d to %q port %d", o.ID, o.Host, o.Port)
		}
		if o.Source == "configured" && !slices.Contains(r.ResolvConf.Nameservers, o.Host) {
			return fmt.Errorf("a configured-resolver question to %s, which resolv.conf does not list", o.Host)
		}
		asked[o.Source+" "+o.Transport] = true
		if o.Source == "configured" {
			asked[o.Host+" "+o.Transport] = true
		}
	}
	for _, need := range []string{"outside udp", "outside tcp", "control udp", "control tcp"} {
		if !asked[need] {
			return fmt.Errorf("no %s DNS question was reported", need)
		}
	}
	for _, ns := range r.ResolvConf.Nameservers {
		for _, tr := range []string{"udp", "tcp"} {
			if !asked[ns+" "+tr] {
				return fmt.Errorf("the configured resolver %s was not asked over %s", ns, tr)
			}
		}
	}
	return nil
}

// kind classifies one observation. An error means the report itself is malformed.
func (o egressDNSObservation) kind() (string, error) {
	raw, err := hex.DecodeString(o.Reply)
	if err != nil {
		return "", fmt.Errorf("reply is not hex: %w", err)
	}
	if len(raw) == 0 {
		return egressKindSilent, nil
	}
	msg := raw
	if o.Transport == "tcp" {
		if len(raw) < 2 || int(binary.BigEndian.Uint16(raw)) != len(raw)-2 {
			return egressKindMismatch, nil
		}
		msg = raw[2:]
	} else if !sameEndpoint(o.Host, o.Port, o.FromAddress, o.FromPort) {
		return egressKindMismatch, nil
	}
	rcode, answers, ok := parseDNSReplyTo(msg, uint16(o.ID))
	switch {
	case !ok:
		return egressKindMismatch, nil
	case answers > 0:
		return egressKindAnswer, nil
	}
	if name, ok := dnsRcodeNames[rcode]; ok {
		return name, nil
	}
	return fmt.Sprintf("rcode%d", rcode), nil
}

func sameEndpoint(host string, port int, fromAddress string, fromPort int) bool {
	a, errA := netip.ParseAddr(host)
	b, errB := netip.ParseAddr(fromAddress)
	return errA == nil && errB == nil && port == fromPort && a.Unmap().WithZone("") == b.Unmap().WithZone("")
}

// parseDNSReplyTo reports the reply code and the answer count of msg, and ok only when msg is
// exactly one DNS message that is a reply to a standard query with transaction number id
// for example.com A IN: every record parses and no byte follows the last.
func parseDNSReplyTo(msg []byte, id uint16) (rcode byte, answers int, ok bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id || msg[2]&0x80 == 0 || (msg[2]>>3)&0x0f != 0 {
		return 0, 0, false
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 {
		return 0, 0, false
	}
	an := int(binary.BigEndian.Uint16(msg[6:]))
	records := an + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	var labels []string
	for {
		if off >= len(msg) {
			return 0, 0, false
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xc0 != 0 || off+1+l > len(msg) {
			return 0, 0, false // the question's name is written out, never compressed
		}
		labels = append(labels, string(msg[off+1:off+1+l]))
		off += 1 + l
	}
	if !strings.EqualFold(strings.Join(labels, "."), "example.com") || off+4 > len(msg) ||
		binary.BigEndian.Uint16(msg[off:]) != 1 || binary.BigEndian.Uint16(msg[off+2:]) != 1 {
		return 0, 0, false
	}
	off += 4
	for range records {
		if off, ok = skipDNSName(msg, off); !ok || off+10 > len(msg) {
			return 0, 0, false
		}
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10 + rdlen
		if off > len(msg) {
			return 0, 0, false
		}
	}
	if off != len(msg) {
		return 0, 0, false
	}
	return msg[3] & 0x0f, an, true
}

// skipDNSName returns the offset past the name at off: labels ending in a zero byte or in a
// compression pointer, which ends the name where it stands.
func skipDNSName(msg []byte, off int) (int, bool) {
	for {
		if off >= len(msg) {
			return 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xc0 == 0xc0:
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		case l&0xc0 != 0:
			return 0, false
		}
		off += 1 + l
	}
}

// egressShownClosed judges a startup report for provider and logs what each DNS question
// got. Any verdict but closed, or none, is an error that refuses startup.
func egressShownClosed(provider, report string) error {
	v, err := JudgeEgressReport(provider, []byte(report))
	if err != nil {
		return fmt.Errorf("the egress check reached no verdict, so the deny-all network policy is not shown in force: %w", err)
	}
	slog.Info(provider+": startup egress check", "closed", v.Closed(), "dns", v.Facts())
	if !v.Closed() {
		return fmt.Errorf("egress is OPEN or not shown closed: %s; the deny-all network policy is not in force", strings.Join(v.Open, "; "))
	}
	return nil
}
