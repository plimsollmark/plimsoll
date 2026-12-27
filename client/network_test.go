package client

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/plimsollmark/plimsoll/internal/clientcases"
	"github.com/plimsollmark/plimsoll/internal/clientsuite"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// networkVerdicts is the Go client's word on every shared case of a bad network
// (internal/clientsuite/testdata/network.json), each call made with the client's own HTTP
// client and the case's timeout as its context's deadline.
func networkVerdicts(t *testing.T) []clientcases.Verdict {
	t.Helper()
	daemons := clientsuite.ServeNetwork(t)
	answerNames(t, daemons)
	big := strings.Repeat("a", 1<<20)
	cases := clientsuite.NetworkCases(t)
	vs := make([]clientcases.Verdict, len(cases))
	var calls sync.WaitGroup
	for i, c := range cases {
		// Together, since most of a case's time is waiting.
		calls.Go(func() {
			r, err := New(daemons[c.Name].URL, WithInsecureHTTP())
			if err != nil {
				t.Error(err)
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.TimeoutMS)*time.Millisecond)
			defer cancel()
			start := time.Now()
			if c.Send == "project" {
				req := sandbox.ProjectRequest{Steps: []string{"true"}}
				for i := range 4 {
					req.Files = append(req.Files, sandbox.File{Path: "f" + strconv.Itoa(i), Content: big})
				}
				_, err = r.RunProject(ctx, req)
			} else {
				_, err = r.Describe(ctx)
			}
			took := time.Since(start)
			whole := map[string]any{"code": "", "notDispatched": markOf(err), "within": took <= time.Duration(c.WithinMS)*time.Millisecond}
			if err != nil {
				whole["code"] = connect.CodeOf(err).String()
			}
			says, serr := c.NetworkSays(whole)
			if serr != nil {
				t.Error(serr)
				return
			}
			t.Logf("%s: %v in %v: %v", c.Name, says, took.Round(time.Millisecond), err)
			vs[i] = clientcases.Say(clientcases.NetworkID(c.Name), clientcases.PathNetwork, says)
		})
	}
	calls.Wait()
	return vs
}

// answerNames makes this process's name lookups answer, for the rest of t, with the
// addresses the network daemon gives each case's host.
func answerNames(t *testing.T, daemons map[string]clientsuite.NetworkDaemon) {
	t.Helper()
	names := map[string][]string{}
	for _, d := range daemons {
		if host, _, err := net.SplitHostPort(strings.TrimPrefix(d.URL, "http://")); err == nil && len(d.Addresses) > 0 {
			names[host+"."] = d.Addresses
		}
	}
	old := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = old })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		// A pipe is not a packet connection, so the resolver speaks DNS over TCP on it: each
		// message after its length.
		here, there := net.Pipe()
		go func() {
			defer func() { _ = there.Close() }()
			for answerQuery(there, names) == nil {
			}
		}()
		return here, nil
	}}
}

func answerQuery(conn net.Conn, names map[string][]string) error {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return err
	}
	b := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, b); err != nil {
		return err
	}
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		return err
	}
	m.Response, m.Authoritative, m.Additionals = true, true, nil
	addresses, known := names[m.Questions[0].Name.String()]
	if !known {
		m.RCode = dnsmessage.RCodeNameError
	}
	for _, a := range addresses {
		ip := net.ParseIP(a)
		var body dnsmessage.ResourceBody
		if v4 := ip.To4(); v4 != nil && m.Questions[0].Type == dnsmessage.TypeA {
			body = &dnsmessage.AResource{A: [4]byte(v4)}
		} else if v4 == nil && m.Questions[0].Type == dnsmessage.TypeAAAA {
			body = &dnsmessage.AAAAResource{AAAA: [16]byte(ip)}
		} else {
			continue
		}
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: body})
	}
	out, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
	return err
}
