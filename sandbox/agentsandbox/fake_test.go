package agentsandbox

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/gen/go/agentsandbox/processv1"
	"github.com/plimsollmark/plimsoll/gen/go/agentsandbox/processv1/processv1connect"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/guestguard"
	"github.com/plimsollmark/plimsoll/sandbox/internal/nativehelper"
	"github.com/plimsollmark/plimsoll/sandbox/internal/runnerwire"
)

const (
	fakeToken  = "a-sandboxd-token-of-at-least-32-characters"
	fakeImage  = "plimsoll/sandbox-agentsandbox@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fakePodIP  = "10.244.0.10"
	fakeHash   = "29c99b14"
	fakeTmpl   = "plimsoll-run"
	fakeAPIKey = "api-token"
	fakeNode   = "node-1"
	// fakeTrustDomain is the trust domain of every fake pod's identity.
	fakeTrustDomain = "plimsoll.test"
	// fakeBoot is the boot ID every fake guest reports, fakeNodeBoot its node's.
	fakeBoot     = "8d3ee747-814b-4758-9f9f-9a4511c052d9"
	fakeNodeBoot = "0f7463ef-d5fc-4a93-9ac0-3056015fe7d3"
)

// fakeAPI is the slice of the Kubernetes API the provider uses, in memory: a warm pool,
// its template, a runtime class, and claims that become ready at once with a sandbox and a
// pod made from the template. Hooks change what the claimed pod or the policies look like.
type fakeAPI struct {
	t   *testing.T
	srv *httptest.Server

	mu             sync.Mutex
	n              int
	claims         map[string]*claim
	created        []claim // every claim as posted
	deleted        []string
	deleteRequests []string
	deleteMode     string // "reject" fails DELETE; "pending" accepts but never removes
	handler        string
	// classUID is the runtime class's UID; classHook edits the class served on its nth
	// read (1 is the first), under the fake's lock.
	classUID   string
	classReads int
	classHook  func(read int, rc *runtimeClass)
	policies   []networkPolicy
	// nodeBoot is the boot ID fakeNode reports; nodeReads counts the node's reads.
	nodeBoot  string
	nodeReads int
	// podHook edits each claimed pod before it is served; tmplHook the template.
	podHook  func(*pod)
	tmplHook func(*podSpec)
	// JSON hooks inject fields the typed read-back must not silently discard.
	podJSONHook func(map[string]any)
	// nodeAddress is the node's own address as the API server states it: the pod's
	// status.hostIP and the node's InternalIP; fakeNodeIP unless a test sets another, and
	// neither is served when it is "".
	nodeAddress      string
	tmplJSONHook     func(map[string]any)
	policiesJSONHook func(map[string]any)
	// createdAt, when set, is the creation time the server stamps (clock skew).
	createdAt func() time.Time
	// neverReady keeps every claim unready.
	neverReady bool
	// ips is each claim's pod address, a fresh one per claim as a cluster gives each pod
	// its own, or ipFor's when it is set (an address passed from a deleted pod to the next);
	// each address has a front of its own before the one fake sandboxd (testProviderWith).
	ips   map[string]string
	ipFor func(n int) string
	// podUID, when set, is the UID the API gives the pod of a claim (default
	// "pod-uid-" and the claim's name).
	podUID func(claim string) string
}

// uidOf is the UID of the pod of claim, as the fake API reports it. Called with f.mu held.
func (f *fakeAPI) uidOf(claim string) string {
	if f.podUID != nil {
		return f.podUID(claim)
	}
	return "pod-uid-" + claim
}

// podAt is the pod the cluster has at ip: the last claim given that address, with its
// pod's name and UID.
func (f *fakeAPI) podAt(ip string) (name, uid string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.created) - 1; i >= 0; i-- {
		if c := f.created[i].Meta.Name; f.ips[c] == ip {
			return "sb-" + c, f.uidOf(c), true
		}
	}
	return "", "", false
}

// keyAttributes are the key volume's attributes every fake template and pod set: the
// closed list as measured on the driver (2026-11-24).
func keyAttributes() map[string]string {
	return map[string]string{
		keyAttr + "issuer-name":   "plimsoll-ca",
		keyAttr + "issuer-kind":   "Issuer",
		keyAttr + "dns-names":     DefaultServerName,
		keyAttr + "uri-sans":      "spiffe://" + fakeTrustDomain + "/ns/${POD_NAMESPACE}/pod/${POD_NAME}/${POD_UID}",
		keyAttr + "key-algorithm": "ECDSA",
		keyAttr + "key-size":      "256",
		keyAttr + "key-encoding":  "PKCS8",
		keyAttr + "key-usages":    "server auth,digital signature",
		keyAttr + "duration":      "720h",
	}
}

// keySource is the key volume's CSI source with attrs.
func keySource(attrs map[string]string) json.RawMessage {
	raw, err := json.Marshal(map[string]any{"driver": keyDriver, "readOnly": true, "volumeAttributes": attrs})
	if err != nil {
		panic(err)
	}
	return raw
}

func goodSpec(digest string) podSpec {
	rc, f, tr := "gvisor", false, true
	return podSpec{
		RuntimeClassName: &rc, AutomountServiceAccountToken: &f, DNSPolicy: "None",
		DNSConfig: &dnsConfig{Nameservers: []string{fixedNameserver}},
		Containers: []container{{
			Name: "sandboxd", Image: fakeImage,
			Command: []string{frontPath, "--root-dir=/work", "--listen-host=127.0.0.1", "--grpc-port=9091", "--auth-token-sha256=" + digest},
			SecurityContext: &securityContext{AllowPrivilegeEscalation: &f, ReadOnlyRootFilesystem: &tr, Capabilities: &struct {
				Add  []string `json:"add,omitempty"`
				Drop []string `json:"drop,omitempty"`
			}{Add: []string{"SETUID", "SETGID"}, Drop: []string{"ALL"}}},
			VolumeMounts:           []volumeMount{{Name: "work", MountPath: "/work"}, {Name: "sandboxd-tls", MountPath: tlsMountPath, ReadOnly: true}},
			TerminationMessagePath: "/root/termination-log",
			Resources: struct {
				Limits   map[string]string `json:"limits,omitempty"`
				Requests map[string]string `json:"requests,omitempty"`
			}{Limits: map[string]string{"memory": "256Mi", "cpu": "1"}},
		}},
		Volumes: []volume{{"name": json.RawMessage(`"work"`), "emptyDir": json.RawMessage(`{"medium":"Memory","sizeLimit":"128Mi"}`)},
			{"name": json.RawMessage(`"sandboxd-tls"`), "csi": keySource(keyAttributes())}},
	}
}

// templatePolicy is what the template controller makes from a template whose policy
// admits plimsoll on 9090 and names no egress rule.
func templatePolicy() networkPolicy {
	var np networkPolicy
	np.Meta.Name = fakeTmpl + "-network-policy"
	np.Meta.UID = "network-policy-uid"
	np.Spec.PodSelector.MatchLabels = map[string]string{"agents.x-k8s.io/sandbox-template-ref-hash": fakeHash}
	np.Spec.PolicyTypes = []string{"Ingress", "Egress"}
	np.Spec.Ingress = []ingressRule{{From: []json.RawMessage{json.RawMessage(`{"ipBlock":{"cidr":"172.24.0.0/16"}}`)}}}
	np.Spec.Ingress[0].Ports = append(np.Spec.Ingress[0].Ports, struct {
		Protocol string          `json:"protocol,omitempty"`
		Port     json.RawMessage `json:"port,omitempty"`
		EndPort  *int            `json:"endPort,omitempty"`
	}{Protocol: "TCP", Port: json.RawMessage(`9090`)})
	return np
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{t: t, claims: map[string]*claim{}, ips: map[string]string{}, handler: "runsc", classUID: "runtime-class-uid", policies: []networkPolicy{templatePolicy()}, nodeBoot: fakeNodeBoot, nodeAddress: fakeNodeIP}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) write(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) writeSpec(w http.ResponseWriter, v any, hook func(map[string]any), template bool) {
	f.writeObject(w, v, func(obj map[string]any) {
		if hook == nil {
			return
		}
		spec := obj["spec"].(map[string]any)
		if template {
			spec = spec["podTemplate"].(map[string]any)["spec"].(map[string]any)
		}
		hook(spec)
	})
}

func (f *fakeAPI) writeObject(w http.ResponseWriter, v any, hook func(map[string]any)) {
	if hook == nil {
		f.write(w, v)
		return
	}
	raw, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		f.t.Fatal(err)
	}
	hook(obj)
	f.write(w, obj)
}

func notFound(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"kind":"Status","reason":"NotFound","message":"not found"}`))
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+fakeAPIKey {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ns := "/namespaces/default/"
	path := r.URL.Path
	switch {
	case path == extensionsAPI+ns+"sandboxwarmpools/pool":
		var wp warmPool
		wp.Spec.SandboxTemplateRef.Name = fakeTmpl
		f.write(w, wp)
	case path == extensionsAPI+ns+"sandboxtemplates/"+fakeTmpl:
		var t template
		t.Spec.PodTemplate.Spec = goodSpec(digestOf(fakeToken))
		if f.tmplHook != nil {
			f.tmplHook(&t.Spec.PodTemplate.Spec)
		}
		f.writeSpec(w, t, f.tmplJSONHook, true)
	case path == runtimeClassPath("gvisor"):
		f.classReads++
		rc := runtimeClass{Meta: objectMeta{Name: "gvisor", UID: f.classUID}, Handler: f.handler}
		if f.classHook != nil {
			f.classHook(f.classReads, &rc)
		}
		f.write(w, rc)
	case path == nodePath(fakeNode):
		f.nodeReads++
		var n node
		n.Meta.Name = fakeNode
		n.Status.NodeInfo.BootID = f.nodeBoot
		f.writeObject(w, n, func(obj map[string]any) {
			if f.nodeAddress != "" {
				obj["status"].(map[string]any)["addresses"] = []any{map[string]any{"type": "InternalIP", "address": f.nodeAddress}}
			}
		})
	case strings.HasPrefix(path, "/api/v1/nodes/"):
		notFound(w)
	case path == networkPoliciesPath("default"):
		f.writeObject(w, networkPolicyList{Items: f.policies}, f.policiesJSONHook)
	case path == claimsPath("default") && r.Method == http.MethodPost:
		var c claim
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.created = append(f.created, c)
		f.n++
		c.Meta.UID = fmt.Sprintf("claim-uid-%d", f.n)
		f.ips[c.Meta.Name] = fmt.Sprintf("10.244.%d.%d", f.n/200, 10+f.n%200)
		if f.ipFor != nil {
			f.ips[c.Meta.Name] = f.ipFor(f.n)
		}
		now := time.Now().Truncate(time.Second)
		if f.createdAt != nil {
			now = f.createdAt()
		}
		c.Meta.CreationTimestamp = &now
		f.claims[c.Meta.Name] = &c
		f.write(w, c)
	case path == claimsPath("default") && r.Method == http.MethodGet:
		var l claimList
		for _, c := range f.claims {
			l.Items = append(l.Items, *c)
		}
		f.write(w, l)
	case strings.HasPrefix(path, claimsPath("default")+"/"):
		name := strings.TrimPrefix(path, claimsPath("default")+"/")
		c, ok := f.claims[name]
		if !ok {
			notFound(w)
			return
		}
		if r.Method == http.MethodDelete {
			f.deleteRequests = append(f.deleteRequests, name)
			if f.deleteMode == "reject" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if f.deleteMode == "pending" {
				now := time.Now()
				c.Meta.DeletionTimestamp = &now
				f.write(w, c)
				return
			}
			delete(f.claims, name)
			f.deleted = append(f.deleted, name)
			f.write(w, map[string]string{"kind": "Status"})
			return
		}
		out := *c
		if !f.neverReady {
			out.Status.Conditions = []condition{{Type: "Ready", Status: "True"}}
			out.Status.Sandbox.Name = "sb-" + name
			out.Status.Sandbox.PodIPs = []string{f.ips[name]}
		}
		f.write(w, out)
	case strings.HasPrefix(path, agentsAPI+ns+"sandboxes/sb-"):
		name := strings.TrimPrefix(path, agentsAPI+ns+"sandboxes/sb-")
		c, ok := f.claims[name]
		if !ok {
			notFound(w)
			return
		}
		var sb sandboxObject
		ctl := true
		sb.Meta = objectMeta{Name: "sb-" + name, UID: "sandbox-uid-" + name, Annotations: map[string]string{"agents.x-k8s.io/sandbox-template-ref": fakeTmpl},
			OwnerReferences: []ownerReference{{Kind: "SandboxClaim", Name: name, UID: c.Meta.UID, Controller: &ctl}}}
		f.write(w, sb)
	case strings.HasPrefix(path, "/api/v1"+ns+"pods/sb-"):
		name := strings.TrimPrefix(path, "/api/v1"+ns+"pods/sb-")
		if _, ok := f.claims[name]; !ok {
			notFound(w)
			return
		}
		ctl := true
		// The API server gives every pod a UID; the fake derives one from the claim's name.
		pd := pod{Meta: objectMeta{Name: "sb-" + name, UID: f.uidOf(name), Labels: map[string]string{"agents.x-k8s.io/sandbox-template-ref-hash": fakeHash},
			OwnerReferences: []ownerReference{{Kind: "Sandbox", Name: "sb-" + name, UID: "sandbox-uid-" + name, Controller: &ctl}}},
			Spec: goodSpec(digestOf(fakeToken))}
		pd.Spec.NodeName = fakeNode
		pd.Status.Phase, pd.Status.PodIP = "Running", f.ips[name]
		pd.Status.ContainerStatuses = append(pd.Status.ContainerStatuses, struct {
			Name    string `json:"name"`
			ImageID string `json:"imageID"`
			Ready   bool   `json:"ready"`
		}{Name: "sandboxd", ImageID: "docker.io/plimsoll/sandbox-agentsandbox@sha256:" + strings.Repeat("1", 64), Ready: true})
		if f.podHook != nil {
			f.podHook(&pd)
		}
		f.writeObject(w, pd, func(obj map[string]any) {
			if f.nodeAddress != "" {
				obj["status"].(map[string]any)["hostIP"] = f.nodeAddress
			}
			if f.podJSONHook != nil {
				f.podJSONHook(obj["spec"].(map[string]any))
			}
		})
	default:
		f.t.Errorf("unexpected API call %s %s", r.Method, path)
		notFound(w)
	}
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fakeSandboxd is a process service that runs nothing: each Start is answered by run,
// given the command and its stdin once the client has closed it.
type fakeSandboxd struct {
	processv1connect.UnimplementedProcessServiceHandler
	t *testing.T
	// backend is the process service in cleartext HTTP/2, as sandboxd serves on loopback;
	// every pod's address is a fakeFront of its own in front of it, as each pod's
	// terminator is in front of its own sandboxd.
	backend *httptest.Server
	// certAt is the certificate the front at a pod's address serves, read at each
	// handshake (a pod's address can pass to another pod); protos its ALPN protocols.
	certAt func(ip string) (*tls.Certificate, error)
	protos []string

	mu     sync.Mutex
	starts [][]string
	auth   []string
	// timeouts holds each call's Grpc-Timeout header, Start and WriteStdin alike.
	timeouts []string
	stdin    map[int32]chan []byte
	bufs     map[int32][]byte
	next     int32
	// run answers a command; hang, when set, makes Start wait for its stream to end.
	run  func(argv []string, stdin []byte) (stdout, stderr string, exit int32)
	hang bool
	// holdAfterExit keeps a guest command's stream open after its exit event until the
	// client ends it, as a stream that never closes would.
	holdAfterExit atomic.Bool
	// tierAnswer is the answer to tierCheck, which is counted in tierChecks, not starts:
	// gVisor's boot line and a seccomp filter unless a test sets another.
	tierAnswer string
	// egressAnswer is the tier check's egress line (podEgressScript's), closedEgress unless a
	// test sets another; egressTargets is the JSON list of targets the last tier check carried.
	egressAnswer  string
	egressTargets string
	// egressFor, when set, answers the tier check's egress line from its whole command, so
	// a test can model a network that answers some targets and not others.
	egressFor   func(cmd []string) string
	mountAnswer string
	mountReport func() string
	tierChecks  int
	// rootHelper is the answer to the root check of the project runner (nativehelper.CheckJS,
	// started as root), counted in helperChecks, not starts: goodRootHelper unless a test sets
	// another.
	rootHelper   *nativehelper.FileReport
	helperChecks int
	// guardRoot and guardCheck answer the guest guard's root check (guardRootScript) and its
	// check from a guest-started program (guardCheckScript), both counted in guardChecks, not
	// starts: the guard inside plimsolld and the check's line, exit 0, unless a test sets
	// another.
	guardRoot   func() (stdout string, exit int32)
	guardCheck  func() (stdout string, exit int32)
	guardChecks int
	// cancelled is closed when a hanging Start sees its stream end.
	cancelled chan struct{}
	// reached counts requests that completed the TLS handshake and reached the handler.
	reached atomic.Int64
	// dialed is the pod address of every connection the provider made, in order; targets
	// is the last boundary script's list of connection attempts beyond the fixed ones.
	dialed  []string
	targets []string
	// fronts are the pods' terminators by address; via names the front each backend
	// connection came through, by the connection's address.
	fronts map[string]*fakeFront
	via    map[string]string
	// served is, for every process start, the URI the certificate of its connection
	// named; viaIdentity holds it by backend connection.
	served      []string
	viaIdentity map[string]string
}

// fakeFront stands in for one pod's TLS terminator: it completes a TLS 1.3 handshake with
// the certificate the pod at its address holds, requires h2, and only then copies the
// decrypted bytes to the process service. handshakes counts completed handshakes, bytes
// the bytes it copied towards the process service, open its connections still copying.
type fakeFront struct {
	ip                      string
	ln                      net.Listener
	handshakes, bytes, open atomic.Int64
}

// countingReader counts what it reads.
type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}

// front is the terminator at ip, started the first time it is asked for.
func (f *fakeSandboxd) front(ip string) *fakeFront {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fr, ok := f.fronts[ip]; ok {
		return fr
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	fr := &fakeFront{ip: ip, ln: ln}
	f.fronts[ip] = fr
	f.t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go f.terminate(fr, raw)
		}
	}()
	return fr
}

// terminate is one connection through a front, as docker/sandboxdtls handles one.
func (f *fakeSandboxd) terminate(fr *fakeFront, raw net.Conn) {
	defer raw.Close()
	identity := ""
	c := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: f.protos,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := f.certAt(fr.ip)
			if err == nil && len(cert.Certificate) > 0 {
				if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil && len(leaf.URIs) > 0 {
					identity = leaf.URIs[0].String()
				}
			}
			return cert, err
		}})
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		return
	}
	fr.handshakes.Add(1)
	if c.ConnectionState().NegotiatedProtocol != "h2" {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	b, err := net.Dial("tcp", f.backend.Listener.Addr().String())
	if err != nil {
		return
	}
	defer b.Close()
	f.mu.Lock()
	f.via[b.LocalAddr().String()] = fr.ip
	f.viaIdentity[b.LocalAddr().String()] = identity
	f.mu.Unlock()
	fr.open.Add(1)
	defer fr.open.Add(-1)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, countingReader{c, &fr.bytes}); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, b); done <- struct{}{} }()
	<-done
	_ = c.Close()
	_ = b.Close()
	<-done
}

// newFakeSandboxdWith serves the fake behind a TLS front per pod address, as each pod's
// terminator serves its sandboxd: every front serves cert when it is set (testProviderWith
// sets certAt to each pod's own instead), HTTP/2 unless protos names other ALPN
// protocols. reached counts every request that got past a handshake.
func newFakeSandboxdWith(t *testing.T, cert *tls.Certificate, protos ...string) *fakeSandboxd {
	f := &fakeSandboxd{t: t, stdin: map[int32]chan []byte{}, bufs: map[int32][]byte{}, cancelled: make(chan struct{}),
		mountAnswer: strings.Join(kataMounts, "\n") + "\n", fronts: map[string]*fakeFront{}, via: map[string]string{}, viaIdentity: map[string]string{},
		tierAnswer: "kernel [   0.000000] Starting gVisor...\nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t2\n", egressAnswer: closedEgress}
	f.certAt = func(string) (*tls.Certificate, error) {
		if cert == nil {
			return nil, errors.New("no certificate")
		}
		return cert, nil
	}
	mux := http.NewServeMux()
	mux.Handle(processv1connect.NewProcessServiceHandler(f))
	f.backend = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.reached.Add(1)
		mux.ServeHTTP(w, r)
	}))
	var cleartext http.Protocols
	cleartext.SetUnencryptedHTTP2(true)
	f.backend.Config.Protocols = &cleartext
	f.backend.Start()
	t.Cleanup(f.backend.Close)
	if len(protos) == 0 {
		protos = []string{"h2"}
	}
	f.protos = protos
	return f
}

// addr is where the pod at ip's terminator is: a front of its own.
func (f *fakeSandboxd) addr(ip string) string { return f.front(ip).ln.Addr().String() }

// fakeNodeIP is the fake node's address, the pod's status.hostIP.
const fakeNodeIP = "172.24.0.2"

// closedEgress is the tier check's egress line from a pod whose network policy is in force:
// every attempt unanswered, the node's kubelet among them.
var closedEgress = egressLine(podEgressTargets(fakeNodeIP), nil)

// egressLine is podEgressScript's line for targets, each "timeout" unless outcomes names it.
func egressLine(targets []string, outcomes map[string]string) string {
	e := map[string]string{}
	for _, t := range targets {
		e["tcp "+t] = "timeout"
	}
	for t, o := range outcomes {
		e["tcp "+t] = o
	}
	b, _ := json.Marshal(e)
	return "egress " + string(b) + "\n"
}

// boundaryTargets is the boundary script's list of extra connection targets, from its
// source as the provider sent it on stdin.
var boundaryTargets = regexp.MustCompile(`const extra = (\[.*?\]), fills = `)

func (f *fakeSandboxd) Start(ctx context.Context, req *connect.Request[processv1.StartRequest], stream *connect.ServerStream[processv1.StartResponse]) error {
	f.mu.Lock()
	f.dialed = append(f.dialed, f.via[req.Peer().Addr])
	f.served = append(f.served, f.viaIdentity[req.Peer().Addr])
	checking := slices.Contains(req.Msg.GetConfig().GetCommand(), tierScript)
	if checking {
		cmd := req.Msg.GetConfig().GetCommand()
		f.egressTargets = cmd[len(cmd)-1]
	}
	helperCheck := slices.Contains(req.Msg.GetConfig().GetCommand(), nativehelper.CheckJS)
	guardRoot := slices.Contains(req.Msg.GetConfig().GetCommand(), guardRootScript)
	guardCheck := slices.Contains(req.Msg.GetConfig().GetCommand(), guardCheckScript)
	switch {
	case checking:
		f.tierChecks++
	case helperCheck:
		f.helperChecks++
	case guardRoot, guardCheck:
		f.guardChecks++
	default:
		f.starts = append(f.starts, req.Msg.GetConfig().GetCommand())
	}
	f.auth = append(f.auth, req.Header().Get("Authorization"))
	f.timeouts = append(f.timeouts, req.Header().Get("Grpc-Timeout"))
	f.next++
	pid := f.next
	in := make(chan []byte, 1)
	f.stdin[pid] = in
	f.mu.Unlock()
	if err := stream.Send(&processv1.StartResponse{Event: &processv1.StartResponse_Init{Init: &processv1.InitEvent{ProcessId: pid}}}); err != nil {
		return err
	}
	if f.hang && !checking {
		<-ctx.Done()
		close(f.cancelled)
		return ctx.Err()
	}
	var stdin []byte
	select {
	case stdin = <-in:
	case <-ctx.Done():
		return ctx.Err()
	}
	var out, errOut string
	var exit int32
	if guardRoot || guardCheck {
		f.mu.Lock()
		answer := f.guardRoot
		if guardCheck {
			answer = f.guardCheck
		}
		f.mu.Unlock()
		switch {
		case answer != nil:
			out, exit = answer()
		case guardRoot:
			out = goodGuardFile()
		default:
			out = guestguard.CheckOK
		}
	} else if helperCheck {
		f.mu.Lock()
		h := goodRootHelper()
		if f.rootHelper != nil {
			h = *f.rootHelper
		}
		f.mu.Unlock()
		b, _ := json.Marshal(h)
		out = string(b)
	} else if checking {
		f.mu.Lock()
		mounts := f.mountAnswer
		if f.mountReport != nil {
			mounts = f.mountReport()
		}
		egressLine := f.egressAnswer
		if f.egressFor != nil {
			egressLine = f.egressFor(req.Msg.GetConfig().GetCommand())
		}
		out = f.tierAnswer + egressLine + "mounts\n" + mounts
		f.mu.Unlock()
	} else {
		out, errOut, exit = f.run(req.Msg.GetConfig().GetCommand(), stdin)
	}
	for _, ev := range []*processv1.StartResponse{
		{Event: &processv1.StartResponse_Stdout{Stdout: []byte(out)}},
		{Event: &processv1.StartResponse_Stderr{Stderr: []byte(errOut)}},
		{Event: &processv1.StartResponse_Exit{Exit: &processv1.ExitEvent{ExitCode: exit}}},
	} {
		if err := stream.Send(ev); err != nil {
			return err
		}
	}
	if !checking && !helperCheck && !guardRoot && !guardCheck && f.holdAfterExit.Load() {
		<-ctx.Done()
	}
	return nil
}

func (f *fakeSandboxd) WriteStdin(_ context.Context, req *connect.Request[processv1.WriteStdinRequest]) (*connect.Response[processv1.WriteStdinResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.timeouts = append(f.timeouts, req.Header().Get("Grpc-Timeout"))
	pid := req.Msg.GetProcessId()
	in, ok := f.stdin[pid]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no process %d", pid))
	}
	if data := req.Msg.GetInput(); data != nil {
		f.bufs[pid] = append(f.bufs[pid], data...)
	} else {
		in <- f.bufs[pid]
	}
	return connect.NewResponse(&processv1.WriteStdinResponse{}), nil
}

// runnerReport answers a runner command the way the project runner does: it reads the plan and
// signs a report of one passing step per plan step, each printing its command.
func runnerReport(t *testing.T, stdin []byte) string {
	t.Helper()
	var plan struct {
		Steps     []string `json:"steps"`
		ReportKey string   `json:"reportKey"`
	}
	if err := json.Unmarshal(stdin, &plan); err != nil {
		t.Fatalf("plan: %v", err)
	}
	key, err := hex.DecodeString(plan.ReportKey)
	if err != nil || len(key) != runnerwire.KeySize {
		t.Fatalf("report key %q", plan.ReportKey)
	}
	type step struct {
		Command string `json:"command"`
		Stdout  []byte `json:"stdoutBase64"`
		Stderr  []byte `json:"stderrBase64"`
	}
	var steps []step
	for _, s := range plan.Steps {
		st := step{Command: s, Stdout: []byte("ran " + s)}
		if s == "node runner-probe.js" { // the smoke test's probe names the sandboxd it found below pid 1
			st.Stderr = []byte("sandboxd 7\n")
		}
		steps = append(steps, st)
	}
	body, _ := json.Marshal(map[string]any{"steps": steps, "artifacts": []any{}})
	h := hmac.New(sha256.New, key)
	h.Write(body)
	return fmt.Sprintf("\n%s %d %x\n%s", runnerwire.Marker, len(body), h.Sum(nil), body)
}

// testProvider is a provider over a fake API and a fake sandboxd.
func testProvider(t *testing.T) (*Provider, *fakeAPI, *fakeSandboxd) {
	t.Helper()
	return testProviderWith(t, nil)
}

// testProviderWith is testProvider with edit applied to the configuration before New.
func testProviderWith(t *testing.T, edit func(*Config)) (*Provider, *fakeAPI, *fakeSandboxd) {
	t.Helper()
	// Every fake pod's sandboxd is served over TLS with a certificate from a CA made for
	// this test, and the provider reaches it through its real pinned channel.
	pki := newTestPKI(t)
	api, sd := newFakeAPI(t), newFakeSandboxdWith(t, nil)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(fakeAPIKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{APIServer: api.srv.URL, CAFile: ca, TokenFile: tok, Namespace: "default", WarmPool: "pool",
		RuntimeClass: "gvisor", Image: fakeImage, RequirePinnedImage: true, SandboxdToken: fakeToken, SandboxdCAFile: pki.caFile(t),
		SandboxdTrustDomain: fakeTrustDomain}
	if edit != nil {
		edit(&cfg)
	}
	// Each pod's front serves the certificate the issuer signed for the pod the cluster has
	// at that address now: the configured name and that pod's identity.
	sd.certAt = func(ip string) (*tls.Certificate, error) {
		name, uid, ok := api.podAt(ip)
		if !ok {
			return nil, fmt.Errorf("no pod at %s", ip)
		}
		cert := pki.podCert(t, cfg.serverName(), podIdentity(cfg.SandboxdTrustDomain, cfg.Namespace, name, uid))
		return &cert, nil
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.dialAddr = sd.addr
	sd.run = func(argv []string, stdin []byte) (string, string, int32) {
		if strings.Contains(strings.Join(argv, " "), nativehelper.InContainer) {
			return runnerReport(t, stdin), "", 0
		}
		return "out:" + string(stdin), "", 0
	}
	return p, api, sd
}

// drained waits for the provider's deletes.
func drained(t *testing.T, p *Provider) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.Drain(ctx); err != nil {
		t.Fatal(err)
	}
}

// refusal is the not-dispatched reason err carries, or "" when it carries none.
func refusal(err error) sandbox.Refusal {
	r, _ := sandbox.NotDispatchedReason(err)
	return r
}

// Both a template and an admission-mutated pod must cross the same closed schema.
func TestPodFieldsAndRootHandlersAreRefused(t *testing.T) {
	cases := []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{"unknown pod field", func(s map[string]any) { s["futurePodField"] = true }, `unknown field "futurePodField"`},
		{"unknown container field", func(s map[string]any) { jsonContainer(s)["futureContainerField"] = true }, `unknown field "futureContainerField"`},
		{"container environment", func(s map[string]any) {
			jsonContainer(s)["env"] = []any{map[string]any{"name": "NODE_OPTIONS", "value": "--require=/work/hook.js"}}
		}, `unknown field "env"`},
		{"unknown security field", func(s map[string]any) {
			jsonContainer(s)["securityContext"].(map[string]any)["futureSecurityField"] = true
		}, `unknown field "futureSecurityField"`},
		{"unknown mount field", func(s map[string]any) {
			jsonContainer(s)["volumeMounts"].([]any)[0].(map[string]any)["subPathExpr"] = "work"
		}, `unknown field "subPathExpr"`},
		{"host port", func(s map[string]any) {
			jsonContainer(s)["ports"] = []any{map[string]any{"containerPort": 9090, "hostPort": 9090}}
		}, "host port"},
	}
	for _, name := range []string{"readinessProbe", "livenessProbe", "startupProbe"} {
		cases = append(cases, struct {
			name string
			edit func(map[string]any)
			want string
		}{name + " exec", func(s map[string]any) {
			jsonContainer(s)[name] = map[string]any{"exec": map[string]any{"command": []string{"/work/hook"}}}
		}, "exec handler"})
	}
	for _, name := range []string{"postStart", "preStop"} {
		cases = append(cases, struct {
			name string
			edit func(map[string]any)
			want string
		}{name + " exec", func(s map[string]any) {
			jsonContainer(s)["lifecycle"] = map[string]any{name: map[string]any{"exec": map[string]any{"command": []string{"/work/hook"}}}}
		}, "exec handler"})
	}
	cases = append(cases, struct {
		name string
		edit func(map[string]any)
		want string
	}{"exec alongside TCP", func(s map[string]any) {
		jsonContainer(s)["readinessProbe"] = map[string]any{"exec": nil, "tcpSocket": map[string]any{"port": 9090}}
	}, "exec handler"})
	for _, tc := range cases {
		for _, template := range []bool{true, false} {
			where := "pod"
			if template {
				where = "template"
			}
			t.Run(where+"/"+tc.name, func(t *testing.T) {
				p, api, sd := testProvider(t)
				if template {
					api.tmplJSONHook = tc.edit
				} else {
					api.podJSONHook = tc.edit
				}
				_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
				if refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want environment refusal containing %q", err, tc.want)
				}
				drained(t, p)
				sd.mu.Lock()
				defer sd.mu.Unlock()
				if len(sd.starts) != 0 || sd.tierChecks != 0 {
					t.Fatal("sent a command to a refused pod")
				}
			})
		}
	}
}

func jsonContainer(s map[string]any) map[string]any {
	return s["containers"].([]any)[0].(map[string]any)
}

// Measured pod defaults and RuntimeClass admission fields, including AKS accounting and
// placement, must survive strict decoding. Network probes never execute a guest file.
func TestPodDefaultsAndNetworkProbesAreAccepted(t *testing.T) {
	for _, action := range []string{"tcpSocket", "httpGet", "grpc"} {
		t.Run(action, func(t *testing.T) {
			p, api, _ := testProvider(t)
			defaults := func(s map[string]any) {
				for k, v := range map[string]any{
					"nodeName": fakeNode, "schedulerName": "default-scheduler", "priority": 0, "preemptionPolicy": "PreemptLowerPriority",
					"serviceAccount": "default", "serviceAccountName": "default", "restartPolicy": "Always", "terminationGracePeriodSeconds": 30,
					"enableServiceLinks": false, "nodeSelector": map[string]string{"runtime": "kata"}, "overhead": map[string]string{"memory": "600Mi", "cpu": "250m"},
					"tolerations": []any{map[string]any{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}},
				} {
					s[k] = v
				}
				c := jsonContainer(s)
				c["imagePullPolicy"] = "Never"
				c["terminationMessagePolicy"] = "File"
				c["ports"] = []any{map[string]any{"containerPort": 9090, "protocol": "TCP"}}
				c["resources"].(map[string]any)["requests"] = map[string]string{"memory": "256Mi", "cpu": "1"}
				sc := c["securityContext"].(map[string]any)
				sc["runAsUser"] = 0
				sc["runAsGroup"] = 0
				for _, name := range []string{"readinessProbe", "livenessProbe", "startupProbe"} {
					c[name] = map[string]any{action: map[string]any{"port": 9090}, "failureThreshold": 3, "periodSeconds": 2, "successThreshold": 1, "timeoutSeconds": 1}
				}
				c["lifecycle"] = map[string]any{"postStart": map[string]any{"httpGet": map[string]any{"port": 8080, "path": "/ready", "scheme": "HTTP"}}, "preStop": map[string]any{"tcpSocket": map[string]any{"port": 9090}}}
			}
			api.tmplJSONHook, api.podJSONHook = defaults, defaults
			if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
				t.Fatal(err)
			}
			drained(t, p)
		})
	}
}

// fakeSmoke answers both smoke-test commands. It reports exactly the template's writable
// roots so a test can change the kernel's mount table independently of the API's paths.
func fakeSmoke(t *testing.T, p *Provider, sd *fakeSandboxd, edit func(*boundaryReport)) {
	t.Helper()
	sd.mountReport = func() string {
		roots, err := p.writableRoots()
		if err != nil {
			t.Error(err)
			return ""
		}
		escape := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)
		out := "none / overlay ro 0 0\n"
		for _, root := range roots {
			out += "tmpfs " + escape.Replace(root) + " tmpfs rw 0 0\n"
		}
		return out
	}
	sd.run = func(argv []string, stdin []byte) (string, string, int32) {
		if strings.Contains(strings.Join(argv, " "), nativehelper.InContainer) {
			return runnerReport(t, stdin), "", 0
		}
		// A snippet other than the boundary script (a later run's) gets the same report,
		// with no attempts beyond the fixed ones.
		var targets []string
		if m := boundaryTargets.FindSubmatch(stdin); m != nil {
			if err := json.Unmarshal(m[1], &targets); err != nil {
				t.Error(err)
				return "", "", 1
			}
			sd.mu.Lock()
			sd.targets = targets
			sd.mu.Unlock()
		}
		ids := strings.Repeat("61000\t", 3) + "61000"
		r := boundaryReport{Node: "v22.23.4", UID: ids, GID: ids, CapEff: "0000000000000000", CapPrm: "0000000000000000", NoNewPrivs: "1", Seccomp: "2", SeccompFilters: "2",
			Sandboxd: map[string]string{"none": "16", "wrong": "16", "front": "ERR_HTTP2_SESSION_ERROR"}, TLSKey: "EACCES", Helper: goodHelper(),
			Env: []string{"HOME", "PATH"}, Resolv: "nameserver 127.0.0.1\n", Swept: 1000, Egress: map[string]string{},
			Dmesg: "[   0.000000] Starting gVisor...", Mounts: []string{"none / overlay ro 0 0", "shm /dev/shm tmpfs rw 0 0"},
		}
		// Every attempt the script makes goes unanswered, as under a policy that denies egress.
		for _, target := range targets {
			r.Egress["tcp "+target] = "timeout"
		}
		if p.IsolationClass() == sandbox.IsolationVM {
			r.Dmesg = kataBoot
			r.Seccomp = "0"
		}
		r.Fill = map[string]struct {
			Wrote int64  `json:"wrote"`
			Code  string `json:"code"`
		}{}
		escape := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)
		for m, size := range p.mounts() {
			r.Mounts = append(r.Mounts, "tmpfs "+escape.Replace(m)+" tmpfs rw 0 0")
			r.Writable = append(r.Writable, m)
			r.Fill[m] = struct {
				Wrote int64  `json:"wrote"`
				Code  string `json:"code"`
			}{size, "ENOSPC"}
		}
		if edit != nil {
			edit(&r)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Error(err)
			return "", "", 1
		}
		return string(out), "", 0
	}
}

// /var/run can link to /run in the image: the API's text check accepts the termination
// path, but the guest sees its node-backed file under /run, a declared tmpfs root.
func TestSmokeRefusesMountsBeneathWritableRoots(t *testing.T) {
	for _, tier := range []string{"runsc", "runc", "kata-clh-runtime-rs"} {
		for _, nested := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/nested=%t", tier, nested), func(t *testing.T) {
				p, api, sd := testProvider(t)
				api.handler = tier
				if tier == "kata-clh-runtime-rs" {
					sd.tierAnswer = kataAnswer
				}
				spec := func(s *podSpec) {
					s.Volumes = append(s.Volumes, volume{"name": json.RawMessage(`"run"`), "emptyDir": json.RawMessage(`{"medium":"Memory","sizeLimit":"32Mi"}`)})
					s.Containers[0].VolumeMounts = append(s.Containers[0].VolumeMounts, volumeMount{Name: "run", MountPath: "/run"})
					s.Containers[0].TerminationMessagePath = "/var/run/termination-log"
					if tier == "runc" {
						s.Containers[0].SecurityContext.SeccompProfile = &seccompProfile{Type: "RuntimeDefault"}
					}
				}
				api.tmplHook = spec
				api.podHook = func(pd *pod) { spec(&pd.Spec) }
				fakeSmoke(t, p, sd, func(r *boundaryReport) {
					// A sibling whose name merely shares a prefix is safe.
					r.Mounts = append(r.Mounts, "none /runtime/log ext4 rw 0 0")
					if nested {
						r.Mounts = append(r.Mounts, "/dev/node-disk /run/termination-log ext4 rw 0 0")
						r.Files = append(r.Files, "/run/termination-log")
					}
				})
				err := p.SmokeTest(context.Background())
				if nested {
					if err == nil || !strings.Contains(err.Error(), "mount point /run/termination-log is beneath writable root /run") {
						t.Fatalf("got %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				drained(t, p)
			})
		}
	}
	for _, tc := range []struct {
		mount string
		roots []string
		fail  bool
	}{
		{`tmpfs /run\040data/file tmpfs ro 0 0`, []string{"/run data"}, true},
		{`tmpfs /run\011data/file tmpfs ro 0 0`, []string{"/run\tdata"}, true},
		{`tmpfs /run\134data/file tmpfs ro 0 0`, []string{`/run\data`}, true},
		{`tmpfs /run tmpfs rw 0 0`, []string{"/run"}, false},
		{`unreadable: EACCES`, []string{"/run"}, true},
	} {
		if err := checkNestedMounts([]string{tc.mount}, tc.roots); (err != nil) != tc.fail {
			t.Errorf("%q: %v", tc.mount, err)
		}
	}
	if err := checkNestedMounts(nil, []string{"/run"}); err == nil {
		t.Fatal("missing mount table accepted")
	}
}

// A failed DELETE and an accepted foreground deletion that never completes must retain
// both ownership and the admission reservation until a later read confirms absence.
func TestPendingClaimDeletionHoldsCapacityUntilConfirmedGone(t *testing.T) {
	for _, mode := range []string{"reject", "pending", "gone before reconciliation"} {
		t.Run(mode, func(t *testing.T) {
			p, api, _ := testProvider(t)
			p.deleteTimeout = 40 * time.Millisecond
			api.deleteMode = mode
			if mode == "gone before reconciliation" {
				api.deleteMode = "pending"
			}
			released := make(chan struct{})
			ctx, returned := sandbox.WithCapacity(context.Background(), func() { close(released) })
			if _, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1"}); err != nil {
				t.Fatal(err)
			}
			returned()
			names := p.leases.Keys()
			if len(names) != 1 {
				t.Fatalf("tracked claims: %v", names)
			}
			name := names[0]
			waitPendingDelete(t, p, name)
			assertHeld := func() {
				t.Helper()
				if !p.leases.Tracked(name) {
					t.Fatal("failed delete lost its lease")
				}
				select {
				case <-released:
					t.Fatal("failed delete gave back capacity")
				default:
				}
			}
			assertHeld()
			dctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			err := p.Drain(dctx)
			cancel()
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("drain hid claim %s: %v", name, err)
			}
			api.mu.Lock()
			timestamp := api.claims[name].Meta.DeletionTimestamp
			api.mu.Unlock()
			if (timestamp != nil) != (mode != "reject") {
				t.Fatalf("mode %s: deletion timestamp %v", mode, timestamp)
			}
			if n, err := p.ReconcileOrphans(context.Background()); err == nil || n != 0 {
				t.Fatalf("still pending: %d, %v", n, err)
			}
			assertHeld()
			api.mu.Lock()
			api.deleteMode = ""
			if mode == "gone before reconciliation" {
				delete(api.claims, name)
			}
			api.mu.Unlock()
			if n, err := p.ReconcileOrphans(context.Background()); err != nil || n != 1 {
				t.Fatalf("recovered: %d, %v", n, err)
			}
			drained(t, p)
			select {
			case <-released:
			default:
				t.Fatal("confirmed deletion retained capacity")
			}
			if n, err := p.ReconcileOrphans(context.Background()); err != nil || n != 0 {
				t.Fatalf("second reconciliation: %d, %v", n, err)
			}
		})
	}
}

func waitPendingDelete(t *testing.T, p *Provider, name string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		// Pending: held, and no deletion of it in progress (claimable, then given back).
		if p.cleanup.Begin(name) {
			p.cleanup.Done(name, false)
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("claim %s did not become pending", name)
}

func TestReconcileDoesNotTakeOverAClaimInUse(t *testing.T) {
	p, api, _ := testProvider(t)
	if err := p.Preflight(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := p.claimSandbox(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := p.ReconcileOrphans(context.Background()); err != nil || n != 0 {
		t.Fatalf("active claim: %d, %v", n, err)
	}
	api.mu.Lock()
	requests := len(api.deleteRequests)
	api.mu.Unlock()
	if requests != 0 {
		t.Fatal("reconciler deleted a live run's claim")
	}
	p.deleteLater(context.Background(), b)
	drained(t, p)
}

func TestOnlyTheProvenNetworkPolicySetRuns(t *testing.T) {
	cases := []struct {
		name   string
		change func(*fakeAPI)
	}{
		{"added", func(f *fakeAPI) {
			np := templatePolicy()
			np.Meta.Name = "new-policy"
			np.Meta.UID = "new-policy-uid"
			np.Spec.PodSelector.MatchLabels = map[string]string{"app": "unrelated"}
			f.policies = append(f.policies, np)
		}},
		{"removed", func(f *fakeAPI) { f.policies = nil }},
		{"replaced with identical spec", func(f *fakeAPI) { f.policies[0].Meta.UID = "replacement-uid" }},
		{"spec changed", func(f *fakeAPI) {
			f.policies[0].Spec.Ingress[0].From = []json.RawMessage{json.RawMessage(`{"ipBlock":{"cidr":"192.0.2.0/24"}}`)}
		}},
		{"unknown spec field changed", func(f *fakeAPI) {
			f.policiesJSONHook = func(o map[string]any) {
				o["items"].([]any)[0].(map[string]any)["spec"].(map[string]any)["futurePolicyField"] = true
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, api, sd := testProvider(t)
			fakeSmoke(t, p, sd, nil)
			if err := p.SmokeTest(context.Background()); err != nil {
				t.Fatal(err)
			}
			drained(t, p)
			sd.mu.Lock()
			before := len(sd.starts)
			checks := sd.tierChecks
			sd.mu.Unlock()
			api.mu.Lock()
			original, marshalErr := json.Marshal(api.policies)
			tc.change(api)
			api.mu.Unlock()
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
			if refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), "network policy set changed") {
				t.Fatalf("run after %s: %v", tc.name, err)
			}
			if err := p.Preflight(context.Background()); err == nil || !strings.Contains(err.Error(), "network policy set changed") {
				t.Fatalf("Preflight after a run met %s: %v; every run is refused", tc.name, err)
			}
			drained(t, p)
			sd.mu.Lock()
			after := len(sd.starts)
			afterChecks := sd.tierChecks
			sd.mu.Unlock()
			if after != before || afterChecks != checks {
				t.Fatal("sent code after a policy change")
			}
			// Repeating the smoke test on this provider cannot silently approve changed policies.
			if err := p.SmokeTest(context.Background()); err == nil || !strings.Contains(err.Error(), "network policy set changed") {
				t.Fatalf("smoke repinned policies: %v", err)
			}
			api.mu.Lock()
			restoreErr := json.Unmarshal(original, &api.policies)
			api.policiesJSONHook = nil
			api.mu.Unlock()
			if restoreErr != nil {
				t.Fatal(restoreErr)
			}
			_, err = p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
			if refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), "network policy set changed") {
				t.Fatalf("restoring the old policies cleared the refusal: %v", err)
			}
			drained(t, p)
		})
	}
}

func TestPolicyMetadataAndListOrderDoNotChangeThePin(t *testing.T) {
	p, api, sd := testProvider(t)
	other := templatePolicy()
	other.Meta.Name = "unrelated"
	other.Meta.UID = "unrelated-uid"
	other.Spec.PodSelector.MatchLabels = map[string]string{"app": "other"}
	api.policies = append(api.policies, other)
	fakeSmoke(t, p, sd, nil)
	if err := p.SmokeTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	drained(t, p)
	api.mu.Lock()
	slices.Reverse(api.policies)
	api.policiesJSONHook = func(o map[string]any) {
		for _, item := range o["items"].([]any) {
			m := item.(map[string]any)["metadata"].(map[string]any)
			m["resourceVersion"] = "new-version"
			m["annotations"] = map[string]string{"operator-note": "updated"}
		}
	}
	api.mu.Unlock()
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	drained(t, p)
}

// The candidate set is fixed before the boundary test, checked in both claimed pods,
// and checked after the runner test. None of those gaps can silently pin another set.
func TestPoliciesCannotChangeWhileTheSmokeTestProvesThem(t *testing.T) {
	for _, duringRunner := range []bool{false, true} {
		t.Run(fmt.Sprintf("during runner=%t", duringRunner), func(t *testing.T) {
			p, api, sd := testProvider(t)
			fakeSmoke(t, p, sd, nil)
			answer := sd.run
			sd.run = func(argv []string, stdin []byte) (string, string, int32) {
				out, stderr, exit := answer(argv, stdin)
				runner := strings.Contains(strings.Join(argv, " "), nativehelper.InContainer)
				if runner == duringRunner {
					api.mu.Lock()
					api.policies[0].Meta.UID = "recreated-during-smoke"
					api.mu.Unlock()
				}
				return out, stderr, exit
			}
			if err := p.SmokeTest(context.Background()); err == nil || !strings.Contains(err.Error(), "network policy set changed") {
				t.Fatalf("changed during smoke: %v", err)
			}
			drained(t, p)
			p.mu.Lock()
			proven := p.proven
			p.mu.Unlock()
			if proven != "" {
				t.Fatal("recorded a successful smoke proof across a policy change")
			}
		})
	}
}

// goodHelper is the boundary test's reading of the image's project runner that passes: the
// native helper this test binary carries for x86-64 (the one machine it is built for),
// root's, mode 0711, as the guest reads it (its size, its read refused, the line its identity
// command prints), on an x86-64 node, whatever machine this test runs on.
func goodHelper() nativehelper.FileReport {
	prog, err := nativehelper.Program(nativehelper.BuiltMachine)
	if err != nil {
		panic(err)
	}
	id, err := nativehelper.Identity()
	if err != nil {
		panic(err)
	}
	zero, mode := 0, 0o711
	return nativehelper.FileReport{Type: "file", UID: &zero, Mode: &mode, Size: int64(len(prog)), Read: "EACCES", Arch: "x64", Identity: id}
}

// goodRootHelper is the root check's reading of the same file: its bytes read, so its SHA-256.
// goodGuardFile is guardRootScript's output for the guard inside plimsolld, installed as the
// image installs it.
func goodGuardFile() string {
	prog, err := guardBytes()
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(prog)
	return fmt.Sprintf("711 0 0 %d regular file\n%s  %s\n", len(prog), hex.EncodeToString(sum[:]), guardPath)
}

func goodRootHelper() nativehelper.FileReport {
	h := goodHelper()
	want, err := nativehelper.Pinned(nativehelper.BuiltMachine)
	if err != nil {
		panic(err)
	}
	h.Read, h.SHA256 = "", want.SHA256
	return h
}

// The smoke test refuses, from the root check that reads the bytes, an image whose project
// runner is the build pinned 1b403142 (file contract 5): the same size as this build, which
// the guest's reading alone cannot tell apart from it but for the identity line that build
// lacks; and another build of the same size, by its SHA-256. The root check runs on the pod
// claimed for the boundary test's peer, as root.
func TestSmokeRefusesTheEarlierHelperBuildByItsBytes(t *testing.T) {
	for name, c := range map[string]struct {
		root  func(*nativehelper.FileReport)
		guest func(*nativehelper.FileReport)
		want  string
	}{
		"the earlier build 1b403142, as root": {func(h *nativehelper.FileReport) {
			h.SHA256, h.Identity, h.IdentityError = "1b403142dc274dd62c6c6eeba429e26833bb7c792ccf79687fb469b48e2d137a", "", "exit 2"
		}, func(*nativehelper.FileReport) {}, "has sha256 1b403142dc274dd62c6c6eeba429e26833bb7c792ccf79687fb469b48e2d137a"},
		"the earlier build 1b403142, as the guest": {func(*nativehelper.FileReport) {}, func(h *nativehelper.FileReport) {
			h.Identity, h.IdentityError = "", "exit 2"
		}, "did not report which build it is"},
		"the root check read nothing": {func(h *nativehelper.FileReport) { h.SHA256, h.Read = "", "EACCES" }, func(*nativehelper.FileReport) {},
			"it is readable by root alone, so the check must read it as root"},
		"an arm64 node, as root": {func(h *nativehelper.FileReport) { h.Arch = "arm64" }, func(*nativehelper.FileReport) {},
			"the sandbox's machine is arm64"},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, sd := testProvider(t)
			root := goodRootHelper()
			c.root(&root)
			sd.mu.Lock()
			sd.rootHelper = &root
			sd.mu.Unlock()
			fakeSmoke(t, p, sd, func(r *boundaryReport) { c.guest(&r.Helper) })
			err := p.SmokeTest(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, nativehelper.ErrNotTheHelper) {
				t.Fatalf("got %v; want a refusal naming %q", err, c.want)
			}
			drained(t, p)
		})
	}
	// The check that passes ran once, as root: no setpriv before the program.
	p, _, sd := testProvider(t)
	fakeSmoke(t, p, sd, func(*boundaryReport) {})
	if err := p.SmokeTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	sd.mu.Lock()
	n := sd.helperChecks
	sd.mu.Unlock()
	if n != 1 {
		t.Fatalf("the root check of the project runner ran %d times; want once", n)
	}
	drained(t, p)
}

// The smoke test refuses an image whose project runner is missing, is another build (another
// size), is readable by the guest or is not root's, before any project runs through it.
func TestSmokeRefusesAnImageWithoutTheRunner(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*nativehelper.FileReport)
		want string
	}{
		"missing": {func(h *nativehelper.FileReport) { *h = nativehelper.FileReport{Error: "ENOENT"} }, "there is no file at " + nativehelper.InContainer},
		"other":   {func(h *nativehelper.FileReport) { h.Size = 7 }, "is 7 bytes; this plimsolld's helper is"},
		"readable": {func(h *nativehelper.FileReport) {
			mode := 0o755
			h.Mode, h.Read, h.SHA256 = &mode, "", strings.Repeat("0", 64)
		},
			"must be readable by root alone"},
		"the guest's": {func(h *nativehelper.FileReport) { uid := guestUID; h.UID = &uid }, "it must be root's"},
		"setgid":      {func(h *nativehelper.FileReport) { mode := 0o2711; h.Mode = &mode }, "no setuid, setgid or sticky bit"},
		"an arm64 node": {func(h *nativehelper.FileReport) { h.Arch = "arm64" },
			"the sandbox's machine is arm64 (node's process.arch); the native helper is built for x86-64 (x64) only"},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, sd := testProvider(t)
			fakeSmoke(t, p, sd, func(r *boundaryReport) { c.edit(&r.Helper) })
			err := p.SmokeTest(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, nativehelper.ErrNotTheHelper) {
				t.Fatalf("got %v; want a refusal naming %q", err, c.want)
			}
			drained(t, p)
		})
	}
}
