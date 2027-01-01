package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox/internal/tiercheck"
)

// dcFake is an in-process stand-in for both Docker Cloud Sandboxes endpoints: the
// management API at its root and one sandbox endpoint under /ep. It speaks the
// Connect JSON shapes the provider sends, records every call, and exposes knobs
// for the failure paths.
type dcFake struct {
	api  string      // the API it speaks: dcAPIConnect (newDCFake's) or dcAPIREST
	rest *dcRESTFake // REST-only state (dockercloud_rest_test.go)

	exchanges      int
	refuseExchange bool
	accessLife     time.Duration
	issued         string
	t              *testing.T
	srv            *httptest.Server

	mu       sync.Mutex
	calls    []string
	creates  []map[string]any
	deletes  []map[string]any
	execs    [][]string
	execCwds []string
	uploads  [][]dcFakeFile

	// knobs
	createStatus   int           // non-zero: CreateSandbox fails with this HTTP status
	createCode     string        // the Connect code it fails with; default resource_exhausted
	createDrop     bool          // CreateSandbox reads the request and drops the connection
	createDelay    time.Duration // CreateSandbox answers this much later, or not at all once its request is cancelled
	opNeverDone    bool          // the create operation never finishes
	deleteNotFound bool          // DeleteSandbox answers not_found
	opPending      bool          // CreateSandbox returns a not-done operation
	waitUnimpl     bool          // WaitOperation answers unimplemented, forcing GetOperation polling
	opError        bool          // the create operation finishes with an error
	reportedName   string        // non-empty: the create's answer names its sandbox this, not the requested name
	reportedCPUs   int
	reportedMemMiB int
	policyMode     string // default NETWORK_POLICY_MODE_DENY_ALL
	policyAllow    []string
	caps           map[string]any
	files          map[string][]byte  // what Download serves
	vanished       []string           // paths the artifact selection lists that Download no longer finds
	selectExit     int                // the artifact selection's exit code
	listPages      [][]map[string]any // ListSandboxes pages
	exec           func(argv []string) (exit int, stdout, stderr string)
	execHandler    func(w http.ResponseWriter, r *http.Request)                     // overrides exec entirely
	execRun        func(cmd []string, cwd string) (exit int, stdout, stderr string) // answers every exec but a mkdir with the whole command, wrapper and all
	execBlock      bool                                                             // Exec blocks until the request is cancelled
	onDelete       func()                                                           // runs as the sandbox is deleted, before it is recorded
	onList         func()                                                           // runs as a page of the sandbox list is read, before it is answered
	listRefuse     string                                                           // a page token the list refuses, invalid argument

	// the undocumented per-sandbox network-policy REST call
	policyPuts      []map[string]any
	policyPutStatus int  // non-zero: the PUT fails with this status
	policyEchoWrong bool // the PUT answers a different policy than requested
	policyIgnored   bool // the PUT answers correctly but the rule never takes effect

	noResources      bool   // the sandbox reports no CPU or memory size
	deleteOpFailures int    // this many delete operations finish with an error before one succeeds
	echoSecret       string // CreateSandbox fails with a message echoing this value
	opErrorEcho      string // the create operation fails with a message echoing this value
	uploadEndEcho    string // the upload stream ends in an error echoing this value
}

type dcFakeFile struct {
	path    string
	mode    float64
	content []byte
}

const dcTestToken = "tok-123"

// dcTestUser is the account the fake's token exchange expects. The live service
// refuses the personal access token itself (TOKEN_INVALID, 2026-09-24); only the
// exchanged bearer is accepted, and the fake enforces the same.
const dcTestUser = "plimsoll-test"

// dcTestAccess builds the fake's exchanged bearer: an unsigned JWT whose exp is
// the given time, which is all the provider reads from it.
func dcTestAccess(exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix()))) + ".sig"
}

func newDCFake(t *testing.T) *dcFake {
	t.Helper()
	f := &dcFake{t: t, api: dcAPIConnect, policyMode: "NETWORK_POLICY_MODE_DENY_ALL"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *dcFake) provider() *DockerCloud {
	return &DockerCloud{
		API:            f.api,
		Token:          dcTestToken,
		Username:       dcTestUser,
		AuthURL:        f.srv.URL + "/v2/auth/token",
		PolicyURL:      f.srv.URL + "/v1",
		APIURL:         f.srv.URL,
		Image:          "registry.example/plimsoll/sandbox@sha256:" + strings.Repeat("a", 64),
		DefaultTimeout: 10 * time.Second,
		MaxTimeout:     20 * time.Second,
	}
}

// waitCreate holds a create for createDelay, as a slow service does; false when its
// request was cancelled first, which then gets no answer.
func (f *dcFake) waitCreate(r *http.Request) bool {
	if f.createDelay <= 0 {
		return true
	}
	t := time.NewTimer(f.createDelay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-r.Context().Done():
		return false
	}
}

func (f *dcFake) called(proc string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == proc {
			n++
		}
	}
	return n
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func connectError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": msg})
}

// readFrames splits a Connect streaming body into its messages.
func readFrames(t *testing.T, body []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(body) > 0 {
		if len(body) < 5 {
			t.Errorf("truncated envelope header")
			return out
		}
		n := binary.BigEndian.Uint32(body[1:5])
		if int(n) > len(body)-5 {
			t.Errorf("truncated envelope body")
			return out
		}
		out = append(out, body[5:5+n])
		body = body[5+n:]
	}
	return out
}

func writeStream(w http.ResponseWriter, msgs ...any) {
	w.Header().Set("Content-Type", "application/connect+json")
	for _, m := range msgs {
		b, _ := json.Marshal(m)
		_, _ = w.Write(connectEnvelope(b))
	}
	end := connectEnvelope([]byte("{}"))
	end[0] = 0x02
	_, _ = w.Write(end)
}

func (f *dcFake) sandbox(name string) map[string]any {
	core := map[string]any{
		"id":     "sb-1",
		"name":   name,
		"status": "SANDBOX_STATUS_RUNNING",
		"endpoint": map[string]any{
			"uri":       f.srv.URL + "/ep",
			"protocol":  "SANDBOX_ENDPOINT_PROTOCOL_CONNECT",
			"sandboxId": "sb-1",
		},
		"createdAt": time.Now().UTC().Format(time.RFC3339),
	}
	res := map[string]any{}
	if !f.noResources {
		// The live service reported exactly the requested size (2026-09-24); the fake
		// echoes the last create's request unless a test overrides it.
		f.mu.Lock()
		if n := len(f.creates); n > 0 {
			if req, ok := f.creates[n-1]["resources"].(map[string]any); ok {
				res["cpus"], res["memoryMib"] = req["cpus"], req["memoryMib"]
			}
		}
		f.mu.Unlock()
		if f.reportedCPUs > 0 {
			res["cpus"] = f.reportedCPUs
		}
		if f.reportedMemMiB > 0 {
			res["memoryMib"] = strconv.Itoa(f.reportedMemMiB)
		}
	}
	if len(res) > 0 {
		core["resources"] = res
	}
	return map[string]any{"core": core, "cloud": map[string]any{"imageDigest": "sha256:" + strings.Repeat("a", 64)}}
}

// deleteOp answers a delete operation: failed while deleteOpFailures lasts.
func (f *dcFake) deleteOp() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteOpFailures > 0 {
		f.deleteOpFailures--
		return map[string]any{"id": "op-del", "done": true, "error": map[string]any{"code": 13, "message": "delete failed"}}
	}
	return map[string]any{"id": "op-del", "done": true, "response": map[string]any{}}
}

func (f *dcFake) doneOp(name string) map[string]any {
	if f.opErrorEcho != "" {
		return map[string]any{"id": "op-1", "done": true, "error": map[string]any{"code": 3, "message": "rejected token " + f.opErrorEcho}}
	}
	if f.opError {
		return map[string]any{"id": "op-1", "done": true, "error": map[string]any{"code": 8, "message": "quota exhausted"}}
	}
	resp := f.sandbox(name)
	resp["@type"] = "type.googleapis.com/docker.sbx.v1.Sandbox"
	return map[string]any{"id": "op-1", "done": true, "response": resp}
}

func (f *dcFake) lastName() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.creates) == 0 {
		return ""
	}
	name, _ := f.creates[len(f.creates)-1]["name"].(string)
	return name
}

func (f *dcFake) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/auth/token" {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		f.exchanges++
		refuse := f.refuseExchange
		life := f.accessLife
		f.mu.Unlock()
		if refuse || in["identifier"] != dcTestUser || in["secret"] != dcTestToken {
			w.WriteHeader(http.StatusUnauthorized)
			// The refusal repeats the token it was sent, the one place a service could.
			writeJSON(w, map[string]string{"detail": "incorrect authentication credentials: " + in["secret"]})
			return
		}
		if life == 0 {
			life = 15 * time.Minute
		}
		tok := dcTestAccess(time.Now().Add(life))
		f.mu.Lock()
		f.issued = tok
		f.mu.Unlock()
		writeJSON(w, map[string]string{"access_token": tok})
		return
	}
	f.mu.Lock()
	issued := f.issued
	f.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/v1/sandboxes/") && strings.HasSuffix(r.URL.Path, "/network-policy") {
		if issued == "" || r.Header.Get("Authorization") != "Bearer "+issued || r.Method != http.MethodPut {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		f.policyPuts = append(f.policyPuts, in)
		status, wrong, ignored := f.policyPutStatus, f.policyEchoWrong, f.policyIgnored
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"refused"}`))
			return
		}
		var allow []string
		for _, a := range in["allowNetworks"].([]any) {
			allow = append(allow, a.(string))
		}
		if !ignored {
			f.mu.Lock()
			f.policyAllow = append(f.policyAllow, allow...)
			f.mu.Unlock()
		}
		echo := map[string]any{"mode": in["mode"], "allowNetworks": allow}
		if wrong {
			echo["allowNetworks"] = []string{"evil.example.com:443"}
		}
		writeJSON(w, echo)
		return
	}
	if f.api == dcAPIREST {
		f.handleREST(w, r)
		return
	}
	if issued == "" || r.Header.Get("Authorization") != "Bearer "+issued {
		connectError(w, http.StatusUnauthorized, "unauthenticated", "bad token")
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.URL.Path)
	f.mu.Unlock()
	var in map[string]any
	if r.Header.Get("Content-Type") == "application/json" {
		if err := json.Unmarshal(body, &in); err != nil {
			f.t.Errorf("%s: request is not JSON: %v", r.URL.Path, err)
		}
	}

	switch r.URL.Path {
	case dcProcGetCapabilities:
		caps := f.caps
		if caps == nil {
			caps = map[string]any{"canAttachPolicies": true}
		}
		writeJSON(w, caps)
	case dcProcCreateSandbox:
		f.mu.Lock()
		f.creates = append(f.creates, in)
		f.mu.Unlock()
		if !f.waitCreate(r) {
			return
		}
		if f.createDrop {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		if f.createStatus != 0 {
			code := f.createCode
			if code == "" {
				code = "resource_exhausted"
			}
			connectError(w, f.createStatus, code, "no capacity")
			return
		}
		if f.echoSecret != "" {
			connectError(w, http.StatusBadRequest, "invalid_argument", "bad request from Authorization: Bearer "+f.echoSecret+" and "+f.echoSecret)
			return
		}
		name, _ := in["name"].(string)
		if f.opPending {
			writeJSON(w, map[string]any{"id": "op-1", "done": false})
			return
		}
		if f.reportedName != "" {
			name = f.reportedName
		}
		writeJSON(w, f.doneOp(name))
	case dcProcWaitOperation:
		if f.waitUnimpl {
			connectError(w, http.StatusNotFound, "unimplemented", "no wait")
			return
		}
		if id, _ := in["id"].(string); strings.HasPrefix(id, "op-del") {
			writeJSON(w, f.deleteOp())
			return
		}
		if f.opNeverDone {
			writeJSON(w, map[string]any{"id": "op-1", "done": false})
			return
		}
		writeJSON(w, f.doneOp(f.lastName()))
	case dcProcGetOperation:
		if id, _ := in["id"].(string); strings.HasPrefix(id, "op-del") {
			writeJSON(w, f.deleteOp())
			return
		}
		if f.opNeverDone {
			writeJSON(w, map[string]any{"id": "op-1", "done": false})
			return
		}
		writeJSON(w, f.doneOp(f.lastName()))
	case dcProcGetSandbox:
		writeJSON(w, f.sandbox(f.lastName()))
	case dcProcEffectivePolicy:
		allow := []any{}
		for _, a := range f.policyAllow {
			allow = append(allow, map[string]any{"network": a, "layer": "POLICY_LAYER_OWNER"})
		}
		writeJSON(w, map[string]any{"mode": f.policyMode, "allowNetworks": allow})
	case dcProcDeleteSandbox:
		if f.onDelete != nil {
			f.onDelete()
		}
		f.mu.Lock()
		f.deletes = append(f.deletes, in)
		f.mu.Unlock()
		if f.deleteNotFound {
			connectError(w, http.StatusNotFound, "not_found", "no such sandbox")
			return
		}
		writeJSON(w, map[string]any{"id": "op-del", "done": false})
	case dcProcListSandboxes:
		if f.onList != nil {
			f.onList()
		}
		page := 0
		if tok, _ := in["pageToken"].(string); tok != "" {
			if tok == f.listRefuse {
				connectError(w, http.StatusBadRequest, "invalid_argument", "invalid page token")
				return
			}
			page, _ = strconv.Atoi(tok)
		}
		out := map[string]any{"sandboxes": []any{}}
		if page < len(f.listPages) {
			out["sandboxes"] = f.listPages[page]
			if page+1 < len(f.listPages) {
				out["nextPageToken"] = strconv.Itoa(page + 1)
			}
		}
		writeJSON(w, out)
	case "/ep" + dcProcExec:
		var cmd []string
		for _, c := range in["cmd"].([]any) {
			cmd = append(cmd, c.(string))
		}
		cwd, _ := in["workingDir"].(string)
		f.mu.Lock()
		f.execs = append(f.execs, cmd)
		f.execCwds = append(f.execCwds, cwd)
		f.mu.Unlock()
		if f.execBlock && cmd[0] != "mkdir" {
			<-r.Context().Done()
			return
		}
		if f.execHandler != nil && cmd[0] != "mkdir" {
			f.execHandler(w, r)
			return
		}
		var exit int
		var stdout, stderr string
		if f.execRun != nil && cmd[0] != "mkdir" {
			exit, stdout, stderr = f.execRun(cmd, cwd)
		} else {
			exit, stdout, stderr = f.answerExec(cmd)
		}
		writeJSON(w, map[string]any{"exitCode": exit, "stdout": []byte(stdout), "stderr": []byte(stderr)})
	case "/ep" + dcProcUpload:
		if ct := r.Header.Get("Content-Type"); ct != "application/connect+json" {
			f.t.Errorf("upload content type = %q", ct)
		}
		var files []dcFakeFile
		for _, msg := range readFrames(f.t, body) {
			var frame struct {
				Header *struct {
					Path string  `json:"path"`
					Mode float64 `json:"mode"`
				} `json:"header"`
				Data []byte `json:"data"`
			}
			if err := json.Unmarshal(msg, &frame); err != nil {
				f.t.Errorf("upload frame is not JSON: %v", err)
				continue
			}
			switch {
			case frame.Header != nil:
				files = append(files, dcFakeFile{path: frame.Header.Path, mode: frame.Header.Mode})
			case frame.Data != nil:
				if len(files) == 0 {
					f.t.Errorf("data frame before header")
					continue
				}
				files[len(files)-1].content = append(files[len(files)-1].content, frame.Data...)
			}
		}
		f.mu.Lock()
		f.uploads = append(f.uploads, files)
		f.mu.Unlock()
		if f.uploadEndEcho != "" {
			end, _ := json.Marshal(map[string]any{"error": map[string]any{
				"code": "internal", "message": "upload refused for Bearer " + f.uploadEndEcho + " and " + f.uploadEndEcho}})
			frame := connectEnvelope(end)
			frame[0] = 0x02
			w.Header().Set("Content-Type", "application/connect+json")
			_, _ = w.Write(frame)
			return
		}
		writeStream(w, map[string]any{"filesWritten": len(files)})
	case "/ep" + dcProcDownload:
		frames := readFrames(f.t, body)
		var req struct {
			Paths []string `json:"paths"`
		}
		if len(frames) != 1 || json.Unmarshal(frames[0], &req) != nil {
			f.t.Errorf("download request is not one JSON frame")
		}
		var msgs []any
		for _, p := range req.Paths {
			content, ok := f.files[p]
			if !ok {
				msgs = append(msgs, map[string]any{"error": map[string]any{"path": p, "message": "no such file"}})
				continue
			}
			msgs = append(msgs, map[string]any{"header": map[string]any{"path": p, "mode": 420}})
			for off := 0; off < len(content); off += 1 << 20 {
				msgs = append(msgs, map[string]any{"data": content[off:min(off+1<<20, len(content))]})
			}
		}
		writeStream(w, msgs...)
	default:
		connectError(w, http.StatusNotFound, "unimplemented", r.URL.Path)
	}
}

// dcInnerArgv returns the command the wrapper runs, checking the wrapper framing.
func dcInnerArgv(t *testing.T, cmd []string) []string {
	t.Helper()
	if len(cmd) < 7 || cmd[0] != "sh" || cmd[1] != "-c" || cmd[2] != dcExecWrapper || cmd[3] != "plimsoll-exec" {
		t.Errorf("guest command is not wrapped: %q", cmd)
		return cmd
	}
	if secs, err := strconv.Atoi(cmd[4]); err != nil || secs < 1 {
		t.Errorf("in-guest time limit %q is not a positive whole number of seconds", cmd[4])
	}
	if _, err := strconv.Atoi(cmd[5]); err != nil {
		t.Errorf("in-guest output cap %q is not a number", cmd[5])
	}
	return cmd[6:]
}

// deletedRefs flattens the recorded DeleteSandbox targets for assertions.
// answerExec is the fake's answer to an exec of cmd (both APIs): a mkdir succeeds
// silently, the artifact selection names the requested paths the fake holds a file for,
// and anything else goes to the test's exec hook.
func (f *dcFake) answerExec(cmd []string) (int, string, string) {
	if cmd[0] == "mkdir" {
		return 0, "", ""
	}
	inner := dcInnerArgv(f.t, cmd)
	if len(inner) > 4 && inner[2] == artifactScript {
		var listed strings.Builder
		for _, p := range inner[5:] {
			if _, ok := f.files[inner[4]+"/"+p]; ok || slices.Contains(f.vanished, p) {
				listed.WriteString(p + "\x00" + inner[4] + "/" + p + "\x00")
			}
		}
		return f.selectExit, listed.String(), ""
	}
	if f.exec != nil {
		return f.exec(inner)
	}
	return 0, "ok\n", ""
}

func (f *dcFake) deletedRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, d := range f.deletes {
		ref, _ := d["sandbox"].(map[string]any)
		for k, v := range ref {
			out = append(out, k+":"+v.(string))
		}
		if force, _ := d["force"].(bool); !force {
			out = append(out, "not-forced")
		}
	}
	return out
}

func (d *DockerCloud) inflightCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.leases.Len()
}

func TestDockerCloudCreateDeniesAllEgressAndWrapsTheSnippet(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		f.exec = func(argv []string) (int, string, string) {
			if strings.Join(argv, " ") != "node /tmp/plimsoll-snippet.cjs" {
				t.Errorf("snippet argv = %q", argv)
			}
			return 0, "dc 42\n", ""
		}
		d := f.provider()
		res, err := d.RunJavaScript(context.Background(), Request{Code: `console.log("dc", 6*7)`})
		if err != nil {
			t.Fatalf("RunJavaScript: %v", err)
		}
		if res.ExitCode != 0 || res.Stdout != "dc 42\n" || res.Sandbox != "dockercloud" {
			t.Fatalf("result = %+v", res)
		}
		tiercheck.Stated(t, "snippet", res.Isolation, d.IsolationClass())

		create := f.creates[0]
		name, _ := create["name"].(string)
		if !strings.HasPrefix(name, dcNamePrefix+d.instance()+"-") || create["requestId"] != name {
			t.Fatalf("sandbox not stamped with this instance: name=%q requestId=%v", name, create["requestId"])
		}
		// No inline policy: the live service fails a create that carries one
		// (2026-09-24). Deny-all comes from the account policy and is read back.
		if _, ok := create["networkPolicies"]; ok {
			t.Fatalf("create carries an inline networkPolicies field: %v", create["networkPolicies"])
		}
		if f.called(dcProcEffectivePolicy) == 0 {
			t.Fatal("the effective egress policy was not read back before the run")
		}
		cloud := create["cloud"].(map[string]any)
		if cloud["imageRef"] != d.Image || cloud["onTimeout"] != "ON_TIMEOUT_DELETE" || cloud["autoResume"] != false {
			t.Fatalf("cloud options = %v", cloud)
		}
		if ttl, _ := cloud["timeout"].(string); !strings.HasSuffix(ttl, "s") || ttl == "0s" {
			t.Fatalf("cloud TTL = %v, want a protojson duration", cloud["timeout"])
		}
		// No envelope configured: the Micro size is requested, since the service
		// refuses a raw-image create without cpus (TestDockerCloudDefaultsToMicroWhenUnset).
		if res, _ := create["resources"].(map[string]any); res["cpus"] != float64(dcDefaultCPUs) {
			t.Fatalf("resources without a configured envelope = %v, want the Micro default", create["resources"])
		}

		// The effective policy is read back before any guest code runs.
		if f.called(dcProcEffectivePolicy) != 1 {
			t.Fatalf("effective network policy read %d times, want 1", f.called(dcProcEffectivePolicy))
		}
		if len(f.uploads) != 1 || len(f.uploads[0]) != 1 || f.uploads[0][0].path != "/tmp/plimsoll-snippet.cjs" ||
			string(f.uploads[0][0].content) != `console.log("dc", 6*7)` {
			t.Fatalf("uploads = %+v", f.uploads)
		}
		if got := f.deletedRefs(); len(got) != 1 || got[0] != "id:sb-1" {
			t.Fatalf("deletes = %v, want one forced delete by id", got)
		}
		if d.inflightCount() != 0 {
			t.Fatal("sandbox still tracked after the run")
		}
	})
}

func TestDockerCloudRequestsAndVerifiesResources(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.MaxVCPU, d.MaxMemoryMB = 2, 1024
		f.reportedCPUs, f.reportedMemMiB = 2, 1024
		if _, err := d.RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
			t.Fatalf("within-cap run failed: %v", err)
		}
		res := f.creates[0]["resources"].(map[string]any)
		if res["cpus"] != float64(2) || res["memoryMib"] != "1024" {
			t.Fatalf("requested resources = %v, want cpus 2 and memoryMib \"1024\"", res)
		}

		for name, tweak := range map[string]func(){
			"cpu over cap":     func() { f.noResources, f.reportedCPUs, f.reportedMemMiB = false, 4, 1024 },
			"memory over cap":  func() { f.noResources, f.reportedCPUs, f.reportedMemMiB = false, 2, 4096 },
			"resources absent": func() { f.noResources, f.reportedCPUs, f.reportedMemMiB = true, 0, 0 },
		} {
			t.Run(name, func(t *testing.T) {
				tweak()
				before := len(f.deletedRefs())
				if _, err := d.RunJavaScript(context.Background(), Request{Code: "1"}); err == nil {
					t.Fatal("run proceeded on a sandbox that does not prove the cap")
				}
				if len(f.deletedRefs()) != before+1 {
					t.Fatal("rejected sandbox was not deleted")
				}
			})
		}
	})
}

func TestDockerCloudRefusesUnlessEgressIsDenied(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		for name, tweak := range map[string]func(*dcFake){
			"allow-all mode": func(f *dcFake) { f.policyMode = "NETWORK_POLICY_MODE_ALLOW_ALL" },
			"numeric allow":  func(f *dcFake) { f.policyMode = "1" },
			"allow rule":     func(f *dcFake) { f.policyAllow = []string{"0.0.0.0/0"} },
		} {
			t.Run(name, func(t *testing.T) {
				f := newDCFakeAPI(t, api)
				tweak(f)
				d := f.provider()
				_, err := d.RunJavaScript(context.Background(), Request{Code: "1"})
				if err == nil || !strings.Contains(err.Error(), "egress") {
					t.Fatalf("err = %v, want an egress-policy refusal", err)
				}
				if len(f.execs) != 0 || len(f.uploads) != 0 {
					t.Fatal("guest work happened before the egress policy was proven")
				}
				if len(f.deletedRefs()) != 1 {
					t.Fatal("sandbox not deleted after the refusal")
				}
			})
		}
		// The number form of DENY_ALL is accepted, since protojson allows it.
		f := newDCFakeAPI(t, api)
		f.policyMode = "2"
		if _, err := f.provider().RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
			t.Fatalf("numeric deny-all refused: %v", err)
		}
	})
}

func TestDockerCloudUploadFramingAndProjectFlow(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		big := strings.Repeat("x", dcUploadChunk+123) // spans two data frames
		var stepArgv [][]string
		f.exec = func(argv []string) (int, string, string) {
			stepArgv = append(stepArgv, argv)
			return 0, "", ""
		}
		f.files = map[string][]byte{"/tmp/plimsoll-project/out/result.txt": []byte("artifact")}
		d := f.provider()
		res, err := d.RunProject(context.Background(), ProjectRequest{
			Files: []File{
				{Path: "main.mjs", Content: "console.log(1)\n"},
				{Path: "lib/big.txt", Content: big},
				{Path: "empty.txt", Content: ""},
			},
			Steps:     []string{"node main.mjs", "echo done"},
			Artifacts: []string{"out/result.txt", "missing.txt"},
		})
		if err != nil {
			t.Fatalf("RunProject: %v", err)
		}
		if res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 2 {
			t.Fatalf("result = %+v", res)
		}

		// One mkdir for the project tree, before the upload.
		if f.execs[0][0] != "mkdir" || strings.Join(f.execs[0], " ") != "mkdir -p -- /tmp/plimsoll-project /tmp/plimsoll-project/lib" {
			t.Fatalf("first exec = %q, want one mkdir -p of the project dirs", f.execs[0])
		}
		// One upload carrying every file and every step script.
		if len(f.uploads) != 1 {
			t.Fatalf("%d uploads, want 1", len(f.uploads))
		}
		got := map[string]dcFakeFile{}
		for _, file := range f.uploads[0] {
			got[file.path] = file
		}
		want := map[string]string{
			"/tmp/plimsoll-project/main.mjs":    "console.log(1)\n",
			"/tmp/plimsoll-project/lib/big.txt": big,
			"/tmp/plimsoll-project/empty.txt":   "",
			"/tmp/plimsoll-step-0.sh":           "node main.mjs",
			"/tmp/plimsoll-step-1.sh":           "echo done",
		}
		if len(got) != len(want) {
			t.Fatalf("uploaded %d files, want %d", len(got), len(want))
		}
		for p, content := range want {
			file, ok := got[p]
			if !ok || string(file.content) != content || file.mode != 0o644 {
				t.Fatalf("upload %s = %+v (present %v)", p, file.mode, ok)
			}
		}
		// Steps run through the wrapper in the project dir, in order.
		if len(stepArgv) != 2 || !slices.Equal(stepArgv[0], []string{"sh", "-c", `sh "$0"; exit $?`, "/tmp/plimsoll-step-0.sh"}) || !slices.Equal(stepArgv[1], []string{"sh", "-c", `sh "$0"; exit $?`, "/tmp/plimsoll-step-1.sh"}) {
			t.Fatalf("step argv = %q", stepArgv)
		}
		if f.execCwds[1] != "/tmp/plimsoll-project" {
			t.Fatalf("step cwd = %q", f.execCwds[1])
		}
		// The existing artifact comes back relative; the missing one is absent.
		if len(res.Artifacts) != 1 || res.Artifacts[0].Path != "out/result.txt" || string(res.Artifacts[0].Content) != "artifact" || res.ArtifactsTruncated {
			t.Fatalf("artifacts = %+v truncated=%v", res.Artifacts, res.ArtifactsTruncated)
		}
		if len(f.deletedRefs()) != 1 {
			t.Fatal("sandbox not deleted")
		}
	})
}

func TestDockerCloudProjectStopsOnFirstFailure(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		f.exec = func(argv []string) (int, string, string) { return 2, "", "boom" }
		res, err := f.provider().RunProject(context.Background(), ProjectRequest{
			Files: []File{{Path: "a.txt", Content: "a"}},
			Steps: []string{"false", "never"},
		})
		if err != nil || res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 || res.Steps[0].ExitCode != 2 || res.Steps[0].Stderr != "boom" {
			t.Fatalf("res = %+v err = %v", res, err)
		}
	})
}

func TestDockerCloudArtifactBudgetTruncates(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		f.files = map[string][]byte{
			"/tmp/plimsoll-project/s.txt": []byte("s"),
			"/tmp/plimsoll-project/a.bin": bytes.Repeat([]byte("a"), 5<<20),
			"/tmp/plimsoll-project/b.bin": bytes.Repeat([]byte("b"), 5<<20),
		}
		// gone.txt was selected and then went missing: it is absent, not cut, so the
		// small file after it still comes back.
		f.vanished = []string{"gone.txt"}
		res, err := f.provider().RunProject(context.Background(), ProjectRequest{
			Files:     []File{{Path: "x", Content: "x"}},
			Steps:     []string{"true"},
			Artifacts: []string{"gone.txt", "s.txt", "a.bin", "b.bin"},
		})
		if err != nil {
			t.Fatalf("RunProject: %v", err)
		}
		if !res.ArtifactsTruncated || len(res.Artifacts) != 2 || res.Artifacts[0].Path != "s.txt" || res.Artifacts[1].Path != "a.bin" || len(res.Artifacts[1].Content) != 5<<20 {
			t.Fatalf("artifacts = %d truncated=%v", len(res.Artifacts), res.ArtifactsTruncated)
		}
	})
}

func TestDockerCloudTruncationFlagsNoMarkers(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.MaxOutputBytes = 10
		// The in-guest head caps at max+1, so 11 bytes means "more existed".
		f.exec = func([]string) (int, string, string) { return 141, "0123456789X", "short" }
		res, err := d.RunJavaScript(context.Background(), Request{Code: "1"})
		if err != nil {
			t.Fatalf("RunJavaScript: %v", err)
		}
		if res.Stdout != "0123456789" || !res.StdoutTruncated || res.Stderr != "short" || res.StderrTruncated || res.ExitCode != 141 || res.TimedOut {
			t.Fatalf("result = %+v", res)
		}
		// The cap the wrapper receives is the host cap plus one.
		if f.execs[0][5] != "11" {
			t.Fatalf("in-guest cap = %s, want 11", f.execs[0][5])
		}
	})
}

func TestDockerCloudFloodIsAFailedUserRun(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.MaxOutputBytes = 16
		f.execHandler = func(w http.ResponseWriter, _ *http.Request) {
			// Far more than the wrapper's caps allow, as guest code writing around them
			// would produce.
			writeJSON(w, map[string]any{"exitCode": 0, "stdout": bytes.Repeat([]byte("y"), 1<<20)})
		}
		res, err := d.RunJavaScript(context.Background(), Request{Code: "1"})
		if err != nil {
			t.Fatalf("a flood must not be an infrastructure error: %v", err)
		}
		if res.ExitCode != exitOutputFlooded || !res.StdoutTruncated || !res.StderrTruncated || res.Stdout != "" {
			t.Fatalf("result = %+v", res)
		}
		if len(f.deletedRefs()) != 1 {
			t.Fatal("sandbox not deleted after a flood")
		}
	})
}

// TestDockerCloudInGuestTimeout: exit 137 counts as a timeout only when the call
// actually lasted the in-guest limit, so a program exiting 137 on its own is not
// misread.
func TestDockerCloudInGuestTimeout(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		var sleep time.Duration
		f.exec = func([]string) (int, string, string) {
			// fixed-wait: the fake command's own run time, set by each case
			time.Sleep(sleep)
			return 137, "partial", ""
		}

		// Budget 3s leaves a 1s in-guest limit after the 2s margin.
		sleep = 1100 * time.Millisecond
		res, err := d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 3 * time.Second})
		if err != nil {
			t.Fatalf("RunJavaScript: %v", err)
		}
		if f.execs[0][4] != "1" {
			t.Fatalf("in-guest limit = %s, want 1", f.execs[0][4])
		}
		if !res.TimedOut || res.ExitCode != 124 || res.Stdout != "partial" {
			t.Fatalf("killed-at-limit result = %+v", res)
		}

		sleep = 0
		res, err = d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 3 * time.Second})
		if err != nil || res.TimedOut || res.ExitCode != 137 {
			t.Fatalf("an immediate exit 137 was read as a timeout: %+v %v", res, err)
		}

		// A project step killed by the in-guest limit makes the run timed_out.
		sleep = 1100 * time.Millisecond
		pres, err := d.RunProject(context.Background(), ProjectRequest{
			Files: []File{{Path: "a", Content: "a"}}, Steps: []string{"sleep 60", "never"}, Timeout: 3 * time.Second,
		})
		if err != nil || pres.Outcome != ProjectOutcomeTimedOut || len(pres.Steps) != 1 || !pres.Steps[0].TimedOut || pres.Steps[0].ExitCode != 124 {
			t.Fatalf("project = %+v err = %v", pres, err)
		}
	})
}

// TestDockerCloudTimeoutIsTheGuestsMeasure: with the wrapper's trailer, whether the
// in-guest limit killed the command is the time it ran inside the VM, not the time the
// answer took to arrive, so a quick exit 137 answered slowly stays an exit 137 (review,
// 2026-10-23). The trailer is stripped from stderr; a line a guest wrote that looks like
// it stays, since only the last line is the wrapper's.
func TestDockerCloudTimeoutIsTheGuestsMeasure(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		var sleep time.Duration
		var stderr string
		f.exec = func([]string) (int, string, string) {
			// fixed-wait: the fake command's own run time, set by each case
			time.Sleep(sleep)
			return 137, "partial", stderr
		}
		trailer := func(cs int) string { return "\n" + dcTrailer + " " + strconv.Itoa(cs) + " 0\n" }

		// Budget 3s leaves a 1s in-guest limit. The command ran 30 ms; the answer took 1.1 s.
		sleep, stderr = 1100*time.Millisecond, "boom"+trailer(3)
		res, err := d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 3 * time.Second})
		if err != nil || res.TimedOut || res.ExitCode != 137 || res.Stderr != "boom" {
			t.Fatalf("a quick exit 137 answered slowly: %+v %v", res, err)
		}
		// The command ran the whole limit inside the VM, answered at once.
		sleep, stderr = 0, trailer(100)
		res, err = d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 3 * time.Second})
		if err != nil || !res.TimedOut || res.ExitCode != 124 || res.Stderr != "" {
			t.Fatalf("killed at the limit inside the VM: %+v %v", res, err)
		}
		// A guest that prints a trailer of its own cannot follow the wrapper's.
		forged := trailer(100)
		sleep, stderr = 0, forged+trailer(2)
		res, err = d.RunJavaScript(context.Background(), Request{Code: "1", Timeout: 3 * time.Second})
		if err != nil || res.TimedOut || res.Stderr != forged {
			t.Fatalf("a forged trailer before the wrapper's: %+v %v", res, err)
		}
	})
}

// TestDockerCloudDeletesOnEveryExitPath: the sandbox is deleted whether the run
// succeeds, fails in the infrastructure, hits the host deadline, or is cancelled,
// and whether or not the create itself succeeded.
func TestDockerCloudDeletesOnEveryExitPath(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		cases := []struct {
			name    string
			setup   func(*dcFake)
			ctx     func() (context.Context, context.CancelFunc)
			timeout time.Duration
			check   func(t *testing.T, res Result, err error)
			wantRef string // "id" or "name"
			// restRef is wantRef on REST, where a sandbox the service never named is
			// looked up by its display name and deleted by ID: "" when nothing exists.
			restRef string
		}{
			{
				name:    "success",
				check:   func(t *testing.T, res Result, err error) { mustNil(t, err) },
				wantRef: "id",
				restRef: "id",
			},
			{
				name: "exec infrastructure error",
				setup: func(f *dcFake) {
					f.execHandler = func(w http.ResponseWriter, _ *http.Request) {
						connectError(w, http.StatusInternalServerError, "internal", "exec broke")
					}
				},
				check: func(t *testing.T, _ Result, err error) {
					if err == nil || !strings.Contains(err.Error(), "exec broke") {
						t.Fatalf("err = %v", err)
					}
				},
				wantRef: "id",
				restRef: "id",
			},
			{
				name:    "host deadline",
				setup:   func(f *dcFake) { f.execBlock = true },
				timeout: 1500 * time.Millisecond,
				check: func(t *testing.T, res Result, err error) {
					if err != nil || !res.TimedOut || res.ExitCode != 124 {
						t.Fatalf("res = %+v err = %v, want a timed-out result", res, err)
					}
				},
				wantRef: "id",
				restRef: "id",
			},
			{
				name:  "context cancel",
				setup: func(f *dcFake) { f.execBlock = true },
				ctx: func() (context.Context, context.CancelFunc) {
					ctx, cancel := context.WithCancel(context.Background())
					time.AfterFunc(300*time.Millisecond, cancel)
					return ctx, cancel
				},
				check: func(t *testing.T, _ Result, err error) {
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("err = %v, want context.Canceled", err)
					}
				},
				wantRef: "id",
				restRef: "id",
			},
			{
				name:  "create rejected",
				setup: func(f *dcFake) { f.createStatus = http.StatusTooManyRequests },
				check: func(t *testing.T, _ Result, err error) {
					// The quota refusal is shed as ErrAtCapacity in plimsoll's words; the
					// service's text goes to the log (TestDockerCloudRefusedCreateIsNotDispatched).
					if !errors.Is(err, ErrAtCapacity) {
						t.Fatalf("err = %v", err)
					}
				},
				wantRef: "name",
				restRef: "", // refused: nothing was made, and the lookup finds nothing
			},
			{
				name:  "create operation failed",
				setup: func(f *dcFake) { f.opError = true },
				check: func(t *testing.T, _ Result, err error) {
					if err == nil || !strings.Contains(err.Error(), "quota exhausted") {
						t.Fatalf("err = %v", err)
					}
				},
				wantRef: "name",
				restRef: "id", // the 202 named the sandbox
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newDCFakeAPI(t, api)
				if tc.setup != nil {
					tc.setup(f)
				}
				d := f.provider()
				ctx, cancel := context.Background(), context.CancelFunc(func() {})
				if tc.ctx != nil {
					ctx, cancel = tc.ctx()
				}
				defer cancel()
				res, err := d.RunJavaScript(ctx, Request{Code: "1", Timeout: tc.timeout})
				tc.check(t, res, err)
				refs, want := f.deletedRefs(), tc.wantRef
				if api == dcAPIREST {
					want = tc.restRef
				}
				if want == "" && len(refs) != 0 {
					t.Fatalf("deletes = %v, want none", refs)
				}
				if want != "" && (len(refs) != 1 || !strings.HasPrefix(refs[0], want+":")) {
					t.Fatalf("deletes = %v, want one forced delete by %s", refs, want)
				}
				if want == "name" && refs[0] != "name:"+f.lastName() {
					t.Fatalf("deleted %s, created %s", refs[0], f.lastName())
				}
				if d.inflightCount() != 0 {
					t.Fatal("sandbox still tracked after the run")
				}
			})
		}
	})
}

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestDockerCloudWaitsForTheCreateOperation(t *testing.T) {
	t.Parallel()
	for _, unimpl := range []bool{false, true} {
		f := newDCFake(t)
		f.opPending, f.waitUnimpl = true, unimpl
		if _, err := f.provider().RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
			t.Fatalf("waitUnimplemented=%v: %v", unimpl, err)
		}
		if unimpl && f.called(dcProcGetOperation) == 0 {
			t.Fatal("did not fall back to GetOperation polling")
		}
		if !unimpl && f.called(dcProcWaitOperation) == 0 {
			t.Fatal("did not use WaitOperation")
		}
	}
}

func TestDockerCloudGrantsAreRefusedBeforeAnyCall(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		grant := &HostAPIGrant{BaseURL: "https://api.example.com"}
		if _, err := d.RunJavaScript(context.Background(), Request{Code: "1", Grant: grant}); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("snippet grant err = %v, want ErrUnsupported", err)
		}
		if _, err := d.RunProject(context.Background(), ProjectRequest{Files: []File{{Path: "a", Content: "a"}}, Steps: []string{"true"}, Grant: grant}); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("project grant err = %v, want ErrUnsupported", err)
		}
		if d.SupportsJavaScriptGrants() || d.SupportsProjectGrants() {
			t.Fatal("dockercloud advertises grant support")
		}
		if len(f.calls) != 0 {
			t.Fatalf("grant refusal made API calls: %v", f.calls)
		}
		if _, err := d.RunModule(context.Background(), ModuleRequest{Model: "vdp", Rows: [][]float64{{1}}, EndTime: 1, Step: 0.1}); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("module err = %v", err)
		}
	})
}

func TestDockerCloudOrphanReconciliation(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.instanceID = "inst1"
		live := dcNamePrefix + "inst1-live"
		d.leases.Track(live)
		sb := func(id, name string) map[string]any {
			return map[string]any{"core": map[string]any{"id": id, "name": name, "createdAt": "2026-09-24T00:00:00Z"}}
		}
		f.listPages = [][]map[string]any{
			{sb("sb-orphan", dcNamePrefix+"inst1-orphan"), sb("sb-live", live), sb("sb-other", dcNamePrefix+"inst2-x")},
			{sb("sb-foreign", "someone-elses-sandbox"), sb("", dcNamePrefix+"inst1-noid"), sb("sb-prefixtrick", dcNamePrefix+"inst1")},
		}
		n, err := d.ReconcileOrphans(context.Background())
		if err != nil {
			t.Fatalf("ReconcileOrphans: %v", err)
		}
		refs := f.deletedRefs()
		want := []string{"id:sb-orphan", "name:" + dcNamePrefix + "inst1-noid"}
		if api == dcAPIREST {
			want = want[:1] // the REST API names every sandbox's uid, so no listing lacks one
		}
		if n != len(want) || strings.Join(refs, ",") != strings.Join(want, ",") {
			t.Fatalf("deleted %d: %v, want %v", n, refs, want)
		}
		if f.called(dcProcListSandboxes) != 2 {
			t.Fatal("did not follow the page token")
		}
	})
}

// A reconciliation pass reads at most dcMaxListPages pages and the next goes on from
// where it stopped, so an orphan past the bound is reached on a later pass while the first
// pages stay full; after the last page the walk starts over, and a saved token the service
// refuses starts the pass over at page one (found in review, 2026-10-27: every pass began
// at page one and stopped at the bound).
func TestDockerCloudReconciliationReachesEveryPage(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.instanceID = "inst1"
		sb := func(id, name string) map[string]any {
			return map[string]any{"core": map[string]any{"id": id, "name": name, "createdAt": "2026-09-24T00:00:00Z"}}
		}
		total := dcMaxListPages + 10
		f.listPages = make([][]map[string]any, total)
		for i := range f.listPages {
			f.listPages[i] = []map[string]any{sb(fmt.Sprintf("sb-other-%d", i), fmt.Sprintf("someone-elses-%d", i))}
		}
		late := dcMaxListPages + 5
		f.listPages[late] = append(f.listPages[late], sb("sb-late", dcNamePrefix+"inst1-late"))
		pass := func(wantDeleted, wantPages int) {
			t.Helper()
			before := f.called(dcProcListSandboxes)
			n, err := d.ReconcileOrphans(context.Background())
			if pages := f.called(dcProcListSandboxes) - before; err != nil || n != wantDeleted || pages != wantPages {
				t.Fatalf("a pass deleted %d reading %d pages, err %v; want %d deleted reading %d pages", n, pages, err, wantDeleted, wantPages)
			}
		}
		pass(0, dcMaxListPages)
		pass(1, total-dcMaxListPages)
		if refs := f.deletedRefs(); strings.Join(refs, ",") != "id:sb-late" {
			t.Fatalf("deleted %v; want the orphan on page %d", refs, late+1)
		}
		f.listPages[0] = append(f.listPages[0], sb("sb-first", dcNamePrefix+"inst1-first"))
		pass(1, dcMaxListPages)
		f.listPages[0] = f.listPages[0][:1] // the Connect fake lists a deleted sandbox still
		d.mu.Lock()
		d.reapFrom = "stale"
		d.mu.Unlock()
		f.listRefuse = "stale"
		pass(0, 1+dcMaxListPages)
	})
}

func TestBuildDockerCloudValidation(t *testing.T) {
	t.Parallel()
	pinned := "registry.example/plimsoll/sandbox@sha256:" + strings.Repeat("b", 64)
	base := func() map[string]string {
		return map[string]string{
			"SANDBOX_PROVIDER":            "dockercloud",
			"SANDBOX_DOCKERCLOUD_API":     "connect", // Connect's URL rules; REST's are in TestBuildDockerCloudREST
			"DOCKER_SBX_TOKEN":            "t",
			"DOCKER_SBX_USERNAME":         "u",
			"SANDBOX_DOCKERCLOUD_API_URL": "https://sbx.example.com/sbx",
			"SANDBOX_DOCKERCLOUD_IMAGE":   pinned,
		}
	}
	p, err := Build(mapEnv(base()))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	d, ok := p.Sandbox.(*DockerCloud)
	if !ok || d.Name() != "dockercloud" || d.IsolationClass() != IsolationVM || !d.SupportsProjects() {
		t.Fatalf("Build returned %T", p.Sandbox)
	}

	env := base()
	env["SANDBOX_CPUS"], env["SANDBOX_MEMORY_MB"] = "2", "2048"
	if p, err := Build(mapEnv(env)); err != nil || p.Sandbox.(*DockerCloud).MaxVCPU != 2 || p.Sandbox.(*DockerCloud).MaxMemoryMB != 2048 {
		t.Fatalf("envelope not applied: %v", err)
	}

	bad := map[string]func(map[string]string){
		"no token":       func(e map[string]string) { delete(e, "DOCKER_SBX_TOKEN") },
		"no API URL":     func(e map[string]string) { delete(e, "SANDBOX_DOCKERCLOUD_API_URL") },
		"no image":       func(e map[string]string) { delete(e, "SANDBOX_DOCKERCLOUD_IMAGE") },
		"cleartext API":  func(e map[string]string) { e["SANDBOX_DOCKERCLOUD_API_URL"] = "http://sbx.example.com" },
		"API with creds": func(e map[string]string) { e["SANDBOX_DOCKERCLOUD_API_URL"] = "https://u:p@sbx.example.com" },
		"API with query": func(e map[string]string) { e["SANDBOX_DOCKERCLOUD_API_URL"] = "https://sbx.example.com/?x=1" },
		"unpinned required": func(e map[string]string) {
			e["SANDBOX_DOCKERCLOUD_IMAGE"], e["SANDBOX_REQUIRE_PINNED_IMAGES"] = "plimsoll/sandbox:latest", "1"
		},
		"upper-case pin required": func(e map[string]string) {
			e["SANDBOX_DOCKERCLOUD_IMAGE"], e["SANDBOX_REQUIRE_PINNED_IMAGES"] = "plimsoll/sandbox"+"@sha256:"+strings.Repeat("AB", 32), "1"
		},
		"bad pinned boolean": func(e map[string]string) { e["SANDBOX_REQUIRE_PINNED_IMAGES"] = "yes" },
		"disk cap":           func(e map[string]string) { e["SANDBOX_DISK_MB"] = "1024" },
		"pids cap":           func(e map[string]string) { e["SANDBOX_PIDS"] = "64" },
		"fractional cpus":    func(e map[string]string) { e["SANDBOX_CPUS"] = "1.5" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			env := base()
			mutate(env)
			if _, err := Build(mapEnv(env)); err == nil {
				t.Fatal("Build accepted an invalid dockercloud configuration")
			}
		})
	}
	// Loopback cleartext is allowed (tests and local sandboxd-style endpoints).
	env = base()
	env["SANDBOX_DOCKERCLOUD_API_URL"] = "http://127.0.0.1:9999"
	if _, err := Build(mapEnv(env)); err != nil {
		t.Fatalf("loopback URL rejected: %v", err)
	}
}

func TestDockerCloudRefusesUnsafeSandboxEndpoint(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	sb := dcSandbox{}
	if err := json.Unmarshal([]byte(`{"core":{"id":"x","status":"SANDBOX_STATUS_RUNNING","endpoint":{"uri":"http://evil.example.com/ep","protocol":"SANDBOX_ENDPOINT_PROTOCOL_CONNECT"}}}`), &sb); err != nil {
		t.Fatal(err)
	}
	if err := d.verifySandbox(sb); err == nil {
		t.Fatal("token would be sent to a cleartext non-loopback endpoint")
	}
	var sb2 dcSandbox
	if err := json.Unmarshal([]byte(`{"core":{"id":"x","status":"SANDBOX_STATUS_RUNNING","endpoint":{"uri":"https://ok.example.com","protocol":"SANDBOX_ENDPOINT_PROTOCOL_UNIX_SOCKET"}}}`), &sb2); err != nil {
		t.Fatal(err)
	}
	if err := d.verifySandbox(sb2); err == nil {
		t.Fatal("unix-socket endpoint accepted")
	}
	var sb3 dcSandbox
	if err := json.Unmarshal([]byte(`{"core":{"id":"x","status":"SANDBOX_STATUS_RUNNING","resources":{"cpus":1,"memoryMib":"2048"},"endpoint":{"uri":"https://ok.example.com"}},"cloud":{"imageDigest":"sha256:`+strings.Repeat("c", 64)+`"}}`), &sb3); err != nil {
		t.Fatal(err)
	}
	if err := d.verifySandbox(sb3); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("err = %v, want a digest mismatch", err)
	}
	// A pinned image with no booted digest reported is refused: no evidence, no run.
	var sb4 dcSandbox
	if err := json.Unmarshal([]byte(`{"core":{"id":"x","status":"SANDBOX_STATUS_RUNNING","resources":{"cpus":1,"memoryMib":"2048"},"endpoint":{"uri":"https://ok.example.com"}}}`), &sb4); err != nil {
		t.Fatal(err)
	}
	if err := d.verifySandbox(sb4); err == nil || !strings.Contains(err.Error(), "no booted image digest") {
		t.Fatalf("err = %v, want a refusal for a missing digest", err)
	}
}

func TestDockerCloudDefaultsToMicroWhenUnset(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.MaxVCPU, d.MaxMemoryMB = 0, 0
		if _, err := d.RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
			t.Fatalf("RunJavaScript: %v", err)
		}
		res, _ := f.creates[0]["resources"].(map[string]any)
		if res["cpus"] != float64(dcDefaultCPUs) || res["memoryMib"] != strconv.Itoa(dcDefaultMemoryMiB) {
			t.Fatalf("requested resources = %v, want the Micro size", res)
		}
	})
}

// dcSmokeGuest simulates the guest side of the startup smoke: the probe script,
// a hung `sleep` the in-guest limit should kill, and a `yes` flood the in-guest
// cap should truncate. The knobs break one property at a time.
type dcSmokeGuest struct {
	t          *testing.T
	probe      func() (int, string, string)
	hangEscape bool // the in-guest limit fails open: sleep runs to completion
	floodEsc   bool // the in-guest cap fails: the flood exits 0 untruncated
}

func (g *dcSmokeGuest) exec(argv []string) (int, string, string) {
	switch strings.Join(argv, " ") {
	case "sh /tmp/plimsoll-smoke-step.sh":
		return g.probe()
	case strings.Join(stepArgv(dcSmokeHangPath), " "):
		// fixed-wait: the fake step's own run time, just past the 1 s in-guest limit under test
		time.Sleep(1100 * time.Millisecond) // the in-guest limit is 1s
		if g.hangEscape {
			return 0, "", ""
		}
		return 137, "", ""
	case "yes":
		if g.floodEsc {
			return 0, "y\n", ""
		}
		return 141, strings.Repeat("y", 64<<10+1), ""
	case "sh -c " + LanguageProbe():
		return 0, "javascript\npython\n", ""
	default:
		g.t.Errorf("unexpected smoke argv %q", argv)
		return 1, "", ""
	}
}

func TestDockerCloudSmokeTest(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		report := func(cwd string, open []string) func() (int, string, string) {
			return func() (int, string, string) {
				openTo := ""
				if len(open) > 0 {
					openTo = open[0]
				}
				return 0, testSmokeReport("v22.0.0", cwd, openTo), ""
			}
		}
		setup := func(t *testing.T, tweak func(*dcFake, *dcSmokeGuest)) *dcFake {
			f := newDCFakeAPI(t, api)
			g := &dcSmokeGuest{t: t, probe: report("/tmp/plimsoll-project", nil)}
			if tweak != nil {
				tweak(f, g)
			}
			f.exec = g.exec
			return f
		}

		f := setup(t, nil)
		if err := f.provider().SmokeTest(context.Background()); err != nil {
			t.Fatalf("SmokeTest: %v", err)
		}
		// Docker Cloud's row lists refused: its side answers every DNS question REFUSED.
		refused := setup(t, func(_ *dcFake, g *dcSmokeGuest) {
			g.probe = func() (int, string, string) {
				return 0, testSmokeReportWith("v22.0.0", "/tmp/plimsoll-project", refusedEverywhere), ""
			}
		})
		if err := refused.provider().SmokeTest(context.Background()); err != nil {
			t.Fatalf("SmokeTest with every DNS question refused: %v", err)
		}
		if f.called(dcProcGetCapabilities) != 1 || len(f.deletedRefs()) != 1 {
			t.Fatal("smoke did not check capabilities or did not delete its sandbox")
		}

		fails := map[string]func(*dcFake, *dcSmokeGuest){
			"missing permission": func(f *dcFake, _ *dcSmokeGuest) {
				f.caps = map[string]any{"canAttachPolicies": true, "permissions": []string{"PERMISSION_SANDBOXES_READ"}}
			},
			"egress open": func(_ *dcFake, g *dcSmokeGuest) {
				g.probe = report("/tmp/plimsoll-project", []string{"https://1.1.1.1"})
			},
			"cwd ignored": func(_ *dcFake, g *dcSmokeGuest) { g.probe = report("/", nil) },
			"dns reply outside the row": func(_ *dcFake, g *dcSmokeGuest) {
				g.probe = func() (int, string, string) {
					return 0, testSmokeReportWith("v22.0.0", "/tmp/plimsoll-project", func(r *testEgressReport) {
						r.replyTo(1, testDNSReply(uint16(r.DNS[1].ID), "example.com", 3, 0))
					}), ""
				}
			},
			"missing toolchain": func(_ *dcFake, g *dcSmokeGuest) {
				g.probe = func() (int, string, string) { return 127, "", "sh: node: not found" }
			},
			"policy not in force":     func(f *dcFake, _ *dcSmokeGuest) { f.policyMode = "NETWORK_POLICY_MODE_ALLOW_ALL" },
			"time limit fails open":   func(_ *dcFake, g *dcSmokeGuest) { g.hangEscape = true },
			"output cap not in force": func(_ *dcFake, g *dcSmokeGuest) { g.floodEsc = true },
		}
		for name, tweak := range fails {
			if api == dcAPIREST && name == "missing permission" {
				continue // the REST API lists no permissions
			}
			t.Run(name, func(t *testing.T) {
				f := setup(t, tweak)
				if err := f.provider().SmokeTest(context.Background()); err == nil {
					t.Fatal("SmokeTest passed")
				}
				if len(f.creates) > 0 && len(f.deletedRefs()) != 1 {
					t.Fatal("smoke sandbox not deleted")
				}
			})
		}
		// A full permission list passes.
		f = setup(t, func(f *dcFake, _ *dcSmokeGuest) {
			var perms []string
			for _, p := range dockerCloudRequiredPermissions {
				perms = append(perms, p.name)
			}
			f.caps = map[string]any{"canAttachPolicies": true, "permissions": perms}
		})
		if err := f.provider().SmokeTest(context.Background()); err != nil {
			t.Fatalf("SmokeTest with full permissions: %v", err)
		}
	})
}

// A language question Docker Cloud does not answer fails the startup test, as on E2B (hunt-quality-433).
func TestDockerCloudSmokeTestFailsOnAnUnansweredLanguageQuestion(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		g := &dcSmokeGuest{t: t, probe: func() (int, string, string) {
			return 0, testSmokeReport("v22.0.0", "/tmp/plimsoll-project", ""), ""
		}}
		f.exec = g.exec
		inner := f.srv.Config.Handler
		f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("python3")) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			inner.ServeHTTP(w, r)
		})
		if err := f.provider().SmokeTest(context.Background()); err == nil || !strings.Contains(err.Error(), "language probe") {
			t.Fatalf("SmokeTest: %v, want the language probe's failure", err)
		}
	})
}

func TestDockerCloudUnauthenticatedIsAnError(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.Token = "wrong"
		_, err := d.RunJavaScript(context.Background(), Request{Code: "1"})
		if !dcCodeIs(err, "unauthenticated") {
			t.Fatalf("err = %v, want unauthenticated", err)
		}
		if strings.Contains(err.Error(), "wrong") {
			t.Fatal("the token leaked into the error text")
		}
	})
}

func TestReadConnectFramesRequiresEndOfStream(t *testing.T) {
	msg := connectEnvelope([]byte(`{}`))
	if err := readConnectFrames(bytes.NewReader(msg), "p", 1<<10, 1<<10, func([]byte) error { return nil }); err == nil {
		t.Fatal("a stream cut before its end frame was accepted")
	}
	end := connectEnvelope([]byte(`{"error":{"code":"internal","message":"x"}}`))
	end[0] = 0x02
	if err := readConnectFrames(bytes.NewReader(end), "p", 1<<10, 1<<10, func([]byte) error { return nil }); !dcCodeIs(err, "internal") {
		t.Fatalf("end-stream error not surfaced: %v", err)
	}
	big := make([]byte, 5)
	binary.BigEndian.PutUint32(big[1:], 1<<20)
	if err := readConnectFrames(bytes.NewReader(big), "p", 1<<10, 1<<30, func([]byte) error { return nil }); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestDockerCloudExchangesTokenAndCaches(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	for i := 0; i < 3; i++ {
		if _, err := d.bearer(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if f.exchanges != 1 {
		t.Fatalf("token exchanged %d times for three calls, want 1", f.exchanges)
	}
}

func TestDockerCloudRefreshesNearExpiry(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	f.accessLife = dcAuthRefreshMargin / 2 // already inside the refresh margin
	d := f.provider()
	for i := 0; i < 2; i++ {
		if _, err := d.bearer(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if f.exchanges != 2 {
		t.Fatalf("a token inside the refresh margin was reused: %d exchanges, want 2", f.exchanges)
	}
}

func TestDockerCloudRefusedExchangeHidesSecret(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	f.refuseExchange = true
	_, err := f.provider().bearer(context.Background())
	if err == nil {
		t.Fatal("a refused exchange returned a token")
	}
	if strings.Contains(err.Error(), dcTestToken) {
		t.Fatalf("error leaks the access token: %v", err)
	}
}

// Go's HTTP client quotes an answer it cannot read in its own error, so a service that
// repeats the token in a broken answer would put it there. It is removed by value,
// whether or not it starts as a token Docker documents does.
func TestDockerCloudBrokenExchangeAnswerHidesSecret(t *testing.T) {
	t.Parallel()
	for _, token := range []string{"dckr_pat_AAAAbbbbCCCC1111", "legacy-1111-2222-no-prefix"} {
		for name, answer := range map[string]string{
			"a Location that does not parse":     "HTTP/1.1 302 Found\r\nLocation: http://x/%zz?t=" + token + "\r\nContent-Length: 0\r\n\r\n",
			"a status line that does not parse":  token + "\r\n\r\n",
			"a header line that does not parse":  "HTTP/1.1 200 OK\r\n" + token + "\r\n\r\n",
			"a trailer line that does not parse": "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + token + "\r\n\r\n",
		} {
			t.Run(name+"/"+token[:6], func(t *testing.T) {
				t.Parallel()
				d := &DockerCloud{Username: "u", Token: " " + token + "\n", AuthURL: rawAnswerServer(t, answer)}
				_, err := d.bearer(context.Background())
				if err == nil {
					t.Fatal("a broken answer returned a token")
				}
				if strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "<redacted>") {
					t.Fatalf("the error carries the token, or the answer was not quoted: %v", err)
				}
			})
		}
	}
}

// The scrubbed error still says what kind of failure it was: a context that ended, and a
// request that never left.
func TestDockerCloudExchangeErrorKeepsItsCause(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String()
	_ = l.Close()
	d := &DockerCloud{Username: "u", Token: "t-0123456789", AuthURL: closed}
	if _, err := d.bearer(context.Background()); !requestNeverLeft(err) {
		t.Fatalf("a refused connection does not read as a request that never left: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.bearer(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled exchange does not match context.Canceled: %v", err)
	}
}

// rawAnswerServer answers one request on loopback with answer's bytes, whatever HTTP
// would say of them, and closes the connection.
func rawAnswerServer(t *testing.T, answer string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if req, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_, _ = io.WriteString(c, answer)
		}
	}()
	return "http://" + l.Addr().String()
}

func TestDockerCloudRequiresUsername(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.Username = ""
	if err := d.validateConfig(); err == nil || !strings.Contains(err.Error(), "DOCKER_SBX_USERNAME") {
		t.Fatalf("missing username accepted: %v", err)
	}
}

func TestDockerCloudJWTExpiry(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	if got := dcJWTExpiry(dcTestAccess(now.Add(900*time.Second)), now); !got.Equal(now.Add(900 * time.Second)) {
		t.Fatalf("exp read as %v", got)
	}
	// A service whose clock is two minutes ahead: its 30 s token ends 30 s from now here.
	ahead := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"iat":%d,"exp":%d}`, now.Unix()+120, now.Unix()+150))
	if got := dcJWTExpiry("a."+ahead+".c", now); !got.Equal(now.Add(30 * time.Second)) {
		t.Fatalf("a token of a service ahead of this clock read as ending %v from now, want 30 s", got.Sub(now))
	}
	for _, bad := range []string{"", "a.b", "a.!!!.c", dcTestAccess(time.Unix(0, 0))} {
		if got := dcJWTExpiry(bad, now); !got.Equal(now.Add(5 * time.Minute)) {
			t.Fatalf("%q: fallback expiry %v", bad, got)
		}
	}
}

// ---- host-API grants ----

// dcGrant is a grant against an httptest upstream that answers GET /items/*.
func dcGrant(t *testing.T) (*HostAPIGrant, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer downstream-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.Path + `"}`))
	}))
	t.Cleanup(up.Close)
	return &HostAPIGrant{BaseURL: up.URL, Allow: []HostRoute{{Method: "GET", Path: "/items/*"}}, Minter: StaticToken("downstream-secret")}, up
}

// Every grant is refused on dockercloud, on both APIs and with a guard URL set:
// marked not dispatched with the reason unsupported (another provider may take the
// run), before any API call or sandbox, and neither payload kind states grant
// support, so Describe reports none and plimsolld mounts no guard. The refusal is
// errDCGrantsRefused: the guard's one network rule does not hold a run to the guard.
// A run without a grant is unchanged. Deletion checks: removing refuseGrant's call
// from either run fails the first check (the guard URL's configuration refusal comes
// next, marked environment); removing it from openGuard fails the openGuard check;
// removing grantsUnrefused from grantsServed fails the support checks; removing the
// guard URL's configuration refusal fails the Preflight check.
func TestDockerCloudRefusesEveryGrant(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		d := f.provider()
		d.GuardURL = "https://guard.example.com/v1/dockercloud/guard"
		grant, _ := dcGrant(t)
		_, jsErr := d.RunJavaScript(context.Background(), Request{Code: "1", Grant: grant})
		_, projErr := d.RunProject(context.Background(), ProjectRequest{Files: []File{{Path: "a", Content: "a"}}, Steps: []string{"true"}, Grant: grant})
		for kind, err := range map[string]error{"snippet": jsErr, "project": projErr} {
			reason, marked := NotDispatchedReason(err)
			if !marked || reason != RefusalUnsupported || !errors.Is(err, errDCGrantsRefused) || !errors.Is(err, ErrUnsupported) {
				t.Fatalf("%s grant: err = %v (marked %v, reason %v), want the grant refusal marked not dispatched, unsupported", kind, err, marked, reason)
			}
		}
		if len(f.calls) != 0 || len(f.creates) != 0 || len(f.policyPuts) != 0 {
			t.Fatalf("the refusals reached the service: calls %v, creates %d, policy PUTs %d", f.calls, len(f.creates), len(f.policyPuts))
		}
		if d.SupportsJavaScriptGrants() || d.SupportsProjectGrants() {
			t.Fatal("dockercloud states grant support while grants are refused")
		}
		if p := d.EgressGuardPath(); p != "" {
			t.Fatalf("guard path %q stated while grants are refused; plimsolld would mount a guard", p)
		}
		if _, _, err := d.openGuard(context.Background(), grant, time.Minute); !errors.Is(err, errDCGrantsRefused) {
			t.Fatalf("openGuard: err = %v, want the grant refusal", err)
		}
		if err := d.Preflight(context.Background()); err == nil || !strings.Contains(err.Error(), "SANDBOX_DOCKERCLOUD_GUARD_URL") || !errors.Is(err, errDCGrantsRefused) {
			t.Fatalf("Preflight with a guard URL: %v, want the grant refusal naming the setting", err)
		}

		// A run without a grant, on a provider with no guard URL, is unchanged.
		plain := f.provider()
		f.exec = func([]string) (int, string, string) { return 0, "ok\n", "" }
		res, err := plain.RunJavaScript(context.Background(), Request{Code: `console.log("ok")`})
		if err != nil || res.ExitCode != 0 || res.Stdout != "ok\n" {
			t.Fatalf("no-grant run: res = %+v, err = %v", res, err)
		}
		if len(f.policyPuts) != 0 {
			t.Fatalf("a no-grant run sent %d policy PUT(s)", len(f.policyPuts))
		}
		if err := plain.Preflight(context.Background()); err != nil {
			t.Fatalf("Preflight with no guard URL: %v", err)
		}
	})
}

func TestDockerCloudGrantSnippetOpensOnlyTheGuard(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.GuardURL = "https://guard.example.com/v1/dockercloud/guard"
	d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
	grant, _ := dcGrant(t)
	if !d.SupportsJavaScriptGrants() || !d.SupportsProjectGrants() || d.EgressGuardPath() != "/v1/dockercloud/guard" {
		t.Fatal("grant capability or guard path not reported")
	}
	var token string
	f.exec = func(argv []string) (int, string, string) {
		// While the run is live its credential is known to the guard.
		body := string(f.uploads[len(f.uploads)-1][0].content)
		i := strings.Index(body, `"X-Plimsoll-Guard":"`)
		if i < 0 {
			t.Fatalf("snippet has no guard header: %.300s", body)
		}
		token = body[i+len(`"X-Plimsoll-Guard":"`):]
		token = token[:strings.Index(token, `"`)]
		if !d.EgressGuardKnownToken(token) {
			t.Fatal("the run's credential is not registered while the run is live")
		}
		// The guest's host.get, as it arrives at the guard.
		req := httptest.NewRequest(http.MethodPost, d.EgressGuardPath(), strings.NewReader(`{"method":"GET","path":"/items/1"}`))
		req.Header.Set(EgressGuardHeader, token)
		rec := httptest.NewRecorder()
		EgressGuardHTTPHandler(d, d.EgressGuardPath(), 4, 0).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("guard call during the run: %d %s", rec.Code, rec.Body.String())
		}
		return 0, "ok\n", ""
	}
	res, err := d.RunJavaScript(context.Background(), Request{Code: `console.log("ok")`, Grant: grant})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("res = %+v err = %v", res, err)
	}
	if len(f.policyPuts) != 1 {
		t.Fatalf("policy PUTs = %d, want 1", len(f.policyPuts))
	}
	put := f.policyPuts[0]
	if put["mode"] != "deny-all" || fmt.Sprint(put["allowNetworks"]) != "[guard.example.com:443]" {
		t.Fatalf("policy PUT = %v, want deny-all with only the guard host on 443", put)
	}
	if res.CallTrace == nil || len(res.CallTrace.Calls) != 1 || res.CallTrace.Calls[0].Route != "/items/*" || res.CallTrace.Calls[0].Status != http.StatusOK {
		t.Fatalf("call trace = %+v, want the one brokered call by route template", res.CallTrace)
	}
	body := string(f.uploads[0][0].content)
	if strings.Contains(body, "downstream-secret") || !strings.Contains(body, "https://guard.example.com/v1/dockercloud/guard") {
		t.Fatal("the snippet carries the downstream credential or lacks the guard URL")
	}
	if d.EgressGuardKnownToken(token) {
		t.Fatal("the run's credential outlived the run")
	}
	if len(f.deletedRefs()) != 1 {
		t.Fatal("sandbox not deleted")
	}
}

func TestDockerCloudNoGrantRunNeverOpensTheNetwork(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.GuardURL = "https://guard.example.com/g"
	d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
	f.exec = func([]string) (int, string, string) { return 0, "", "" }
	if _, err := d.RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	if len(f.policyPuts) != 0 {
		t.Fatalf("a no-grant run sent %d policy PUT(s)", len(f.policyPuts))
	}
}

func TestDockerCloudGrantFailsClosed(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*dcFake){
		"policy PUT refused":               func(f *dcFake) { f.policyPutStatus = http.StatusForbidden },
		"policy PUT echoes another":        func(f *dcFake) { f.policyEchoWrong = true },
		"rule accepted, never in force":    func(f *dcFake) { f.policyIgnored = true },
		"an extra rule from another layer": func(f *dcFake) { f.policyAllow = []string{"registry.npmjs.org:443"} },
		"mode not deny-all":                func(f *dcFake) { f.policyMode = "NETWORK_POLICY_MODE_ALLOW_ALL" },
	}
	for name, tweak := range cases {
		t.Run(name, func(t *testing.T) {
			f := newDCFake(t)
			tweak(f)
			d := f.provider()
			d.GuardURL = "https://guard.example.com/g"
			d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
			grant, _ := dcGrant(t)
			ran := false
			f.exec = func([]string) (int, string, string) { ran = true; return 0, "", "" }
			if _, err := d.RunJavaScript(context.Background(), Request{Code: "1", Grant: grant}); err == nil {
				t.Fatal("the run proceeded")
			}
			if ran {
				t.Fatal("caller code ran before the network was proven")
			}
			if len(f.creates) > 0 && len(f.deletedRefs()) != 1 {
				t.Fatal("sandbox not deleted")
			}
		})
	}
}

func TestDockerCloudGrantProjectPreloadsTheClient(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.GuardURL = "https://guard.example.com/g"
	d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
	grant, _ := dcGrant(t)
	var steps [][]string
	f.exec = func(argv []string) (int, string, string) {
		if len(argv) > 0 && (argv[0] == "env" || argv[0] == "sh") {
			steps = append(steps, argv)
		}
		return 0, "", ""
	}
	res, err := d.RunProject(context.Background(), ProjectRequest{
		Files: []File{{Path: "main.mjs", Content: "await host.get('/items/1')"}}, Steps: []string{"node main.mjs"}, Grant: grant})
	if err != nil || res.Outcome != ProjectOutcomeCompleted {
		t.Fatalf("res = %+v err = %v", res, err)
	}
	if len(steps) != 1 || strings.Join(steps[0][:2], " ") != "env NODE_OPTIONS=--import "+dcHostModulePath {
		t.Fatalf("step argv = %v, want the guard client preloaded", steps)
	}
	found := false
	for _, file := range f.uploads[0] {
		if file.path == dcHostModulePath {
			found = true
			if !strings.Contains(string(file.content), `"X-Plimsoll-Guard":"crg_`) || strings.Contains(string(file.content), "downstream-secret") {
				t.Fatal("the host module lacks the run credential or carries the downstream credential")
			}
		}
	}
	if !found {
		t.Fatal("host module not staged")
	}
}

// The guard itself, through the shared HTTP handler: a live run's credential and an
// allowed route reach the upstream with the downstream credential added outside the
// VM; a wrong route, a forged credential and an expired one are refused.
func TestDockerCloudGuardEnforcesTheGrant(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.GuardURL = "https://guard.example.com/v1/dockercloud/guard"
	d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
	grant, _ := dcGrant(t)
	guard, closeGuard, err := d.openGuard(context.Background(), grant, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h := EgressGuardHTTPHandler(d, d.EgressGuardPath(), 4, 0)
	call := func(token, method, path string) (int, string) {
		body := `{"method":"` + method + `","path":"` + path + `"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/dockercloud/guard", strings.NewReader(body))
		if token != "" {
			req.Header.Set(EgressGuardHeader, token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := call(guard.token, "GET", "/items/7"); code != http.StatusOK || !strings.Contains(body, "/items/7") {
		t.Fatalf("allowed call: %d %s", code, body)
	}
	if code, _ := call(guard.token, "GET", "/admin"); code < 400 {
		t.Fatalf("a route outside the grant was allowed: %d", code)
	}
	if code, _ := call(guard.token, "DELETE", "/items/7"); code < 400 {
		t.Fatalf("a method outside the grant was allowed: %d", code)
	}
	if code, _ := call("crg_forged", "GET", "/items/7"); code != http.StatusUnauthorized {
		t.Fatalf("forged credential: %d", code)
	}
	if code, _ := call("", "GET", "/items/7"); code != http.StatusUnauthorized {
		t.Fatalf("missing credential: %d", code)
	}
	closeGuard()
	if code, _ := call(guard.token, "GET", "/items/7"); code != http.StatusUnauthorized {
		t.Fatalf("expired credential: %d", code)
	}
}

func TestBuildDockerCloudRejectsABadGuardURL(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"SANDBOX_PROVIDER": "dockercloud", "DOCKER_SBX_TOKEN": "t", "DOCKER_SBX_USERNAME": "u",
		"SANDBOX_DOCKERCLOUD_API":     "connect", // grants are Connect's
		"SANDBOX_DOCKERCLOUD_API_URL": "https://api.example.com/sbx",
		"SANDBOX_DOCKERCLOUD_IMAGE":   "registry.example/img@sha256:" + strings.Repeat("a", 64),
	}
	for _, bad := range []string{"http://guard.example.com/g", "https://guard.example.com:8443/g", "https://localhost/g", "https://guard.example.com/a/../b"} {
		env["SANDBOX_DOCKERCLOUD_GUARD_URL"] = bad
		if _, err := Build(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "SANDBOX_DOCKERCLOUD_GUARD_URL") || errors.Is(err, errDCGrantsRefused) {
			t.Fatalf("%s: err = %v, want the guard URL's own refusal", bad, err)
		}
	}
	// A well-formed guard URL fails configuration too: grants are refused on
	// dockercloud, so a daemon configured for them does not start quietly without them.
	env["SANDBOX_DOCKERCLOUD_GUARD_URL"] = "https://guard.example.com"
	if _, err := Build(func(k string) string { return env[k] }); !errors.Is(err, errDCGrantsRefused) {
		t.Fatalf("a well-formed guard URL: err = %v, want the grant refusal", err)
	}
	// The refused guard path, kept tested for a re-enable: a URL with no path serves
	// the default one.
	d := &DockerCloud{GuardURL: "https://guard.example.com", grantsUnrefused: true}
	if d.EgressGuardPath() != dcGuardDefaultPath {
		t.Fatal("a configured guard URL does not expose the default guard path")
	}
}

// An accepted DeleteSandbox is not a completed deletion: a failed delete operation
// makes teardown retry until one succeeds.
func TestDockerCloudDeleteWaitsForItsOperation(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		f.deleteOpFailures = 1
		d := f.provider()
		f.exec = func([]string) (int, string, string) { return 0, "", "" }
		if _, err := d.RunJavaScript(context.Background(), Request{Code: "1"}); err != nil {
			t.Fatal(err)
		}
		if n := len(f.deletedRefs()); n != 2 {
			t.Fatalf("delete requests = %d, want 2 (the first operation failed, the retry succeeded)", n)
		}
	})
}

func TestDockerCloudRefusesUnreportedOrLargerSize(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		for name, tweak := range map[string]func(*dcFake){
			"no size reported":       func(f *dcFake) { f.noResources = true },
			"more CPU than asked":    func(f *dcFake) { f.reportedCPUs = 2 },
			"more memory than asked": func(f *dcFake) { f.reportedMemMiB = 4096 },
		} {
			t.Run(name, func(t *testing.T) {
				f := newDCFakeAPI(t, api)
				tweak(f)
				d := f.provider()
				d.MaxVCPU, d.MaxMemoryMB = 0, 0 // the Micro default is the requested size
				ran := false
				f.exec = func([]string) (int, string, string) { ran = true; return 0, "", "" }
				if _, err := d.RunJavaScript(context.Background(), Request{Code: "1"}); err == nil || ran {
					t.Fatalf("err = %v, ran = %v; want a refusal before any code", err, ran)
				}
			})
		}
	})
}

// Vendor text that echoes the exchanged bearer, the personal access token or a JWT
// never reaches an error.
func TestDockerCloudErrorsNeverCarryCredentials(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		for name, tweak := range map[string]func(*dcFake, string){
			"connect error":    func(f *dcFake, s string) { f.echoSecret = s },
			"failed operation": func(f *dcFake, s string) { f.opErrorEcho = s },
			"stream end error": func(f *dcFake, s string) { f.uploadEndEcho = s },
		} {
			t.Run(name, func(t *testing.T) {
				f := newDCFakeAPI(t, api)
				d := f.provider()
				// Mint the bearer first so the fake can echo the real one.
				if _, err := d.bearer(context.Background()); err != nil {
					t.Fatal(err)
				}
				tweak(f, f.issued)
				_, err := d.RunJavaScript(context.Background(), Request{Code: "1"})
				if err == nil {
					t.Fatal("run succeeded")
				}
				if strings.Contains(err.Error(), f.issued) || strings.Contains(err.Error(), dcTestToken) || !strings.Contains(err.Error(), "<redacted>") {
					t.Fatalf("error carries a credential or was not scrubbed: %v", err)
				}
			})
		}
		if got := truncateForError("x dckr_pat_AbC-123 y crg_" + strings.Repeat("a", 64)); strings.Contains(got, "dckr_pat_") || strings.Contains(got, "crg_") {
			t.Fatalf("personal token or guard credential survived: %q", got)
		}
		// The two prefixes Docker documents for its access tokens, and one it might add.
		for _, prefix := range []string{"dckr_pat_", "dckr_oat_", "dckr_new_"} {
			if got := truncateForError("login of " + prefix + "7awgM4jG5-Qv_cvmN refused"); got != "login of <redacted> refused" {
				t.Fatalf("a token that starts %s survived: %q", prefix, got)
			}
		}
	})
}

// The grant ends with the run's code, before the teardown: a guard call a process the
// guest detached makes while the sandbox is being deleted is refused, not served
// after the trace was returned (v0.15.0 review, L16).
func TestDockerCloudGrantEndsBeforeTheTeardown(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.GuardURL = "https://guard.example.com/v1/dockercloud/guard"
	d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
	grant, _ := dcGrant(t)
	var token string
	f.exec = func(argv []string) (int, string, string) {
		body := string(f.uploads[len(f.uploads)-1][0].content)
		i := strings.Index(body, `"X-Plimsoll-Guard":"`)
		token = body[i+len(`"X-Plimsoll-Guard":"`):]
		token = token[:strings.Index(token, `"`)]
		return 0, "ok\n", ""
	}
	late := -1
	f.onDelete = func() {
		req := httptest.NewRequest(http.MethodPost, d.EgressGuardPath(), strings.NewReader(`{"method":"GET","path":"/items/1"}`))
		req.Header.Set(EgressGuardHeader, token)
		rec := httptest.NewRecorder()
		EgressGuardHTTPHandler(d, d.EgressGuardPath(), 4, 0).ServeHTTP(rec, req)
		late = rec.Code
	}
	res, err := d.RunJavaScript(context.Background(), Request{Code: `console.log("ok")`, Grant: grant})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("res = %+v err = %v", res, err)
	}
	if late == http.StatusOK {
		t.Fatal("a guard call during the teardown was served after the run's trace was taken")
	}
	if late == -1 {
		t.Fatal("the teardown made no guard call; the test proves nothing")
	}
}

// A run that brokered a call and then failed returns its trace with the error (review
// F11): the call happened, and the daemon counts calls from the returned result.
func TestDockerCloudFailedRunKeepsItsCallTrace(t *testing.T) {
	t.Parallel()
	f := newDCFake(t)
	d := f.provider()
	d.GuardURL = "https://guard.example.com/v1/dockercloud/guard"
	d.grantsUnrefused = true // the refused guard path, kept tested for a re-enable
	grant, _ := dcGrant(t)
	served := -1
	f.execHandler = func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		body := string(f.uploads[len(f.uploads)-1][0].content)
		f.mu.Unlock()
		i := strings.Index(body, `"X-Plimsoll-Guard":"`)
		token := body[i+len(`"X-Plimsoll-Guard":"`):]
		token = token[:strings.Index(token, `"`)]
		req := httptest.NewRequest(http.MethodPost, d.EgressGuardPath(), strings.NewReader(`{"method":"GET","path":"/items/1"}`))
		req.Header.Set(EgressGuardHeader, token)
		rec := httptest.NewRecorder()
		EgressGuardHTTPHandler(d, d.EgressGuardPath(), 4, 0).ServeHTTP(rec, req)
		served = rec.Code
		http.Error(w, "exec stream broke", http.StatusInternalServerError) // after the call: post-dispatch
	}
	res, err := d.RunJavaScript(context.Background(), Request{Code: `console.log("ok")`, Grant: grant})
	if served != http.StatusOK {
		t.Fatalf("the guard call during the run answered %d; the test proves nothing", served)
	}
	if err == nil {
		t.Fatalf("the run with a broken exec returned no error: %+v", res)
	}
	if res.CallTrace.Len() != 1 {
		t.Fatalf("the failed run's trace: %+v; want the one call it brokered", res.CallTrace)
	}
}

// When every delete of a run's sandbox fails, the provider says so on the run's
// context (TeardownGaveUp), so a caller that meters runs charges the run's whole
// reservation: the sandbox bills until its TTL. A retry that succeeds says nothing.
func TestDockerCloudReportsADeleteThatGaveUp(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		for _, tc := range []struct {
			failures int
			want     bool
		}{{1, false}, {meteredDeleteAttempts, true}} {
			f := newDCFakeAPI(t, api)
			f.deleteOpFailures = tc.failures
			d := f.provider()
			f.exec = func([]string) (int, string, string) { return 0, "", "" }
			ctx, gaveUp := WatchTeardown(context.Background())
			if _, err := d.RunJavaScript(ctx, Request{Code: "1"}); err != nil {
				t.Fatal(err)
			}
			if gaveUp() != tc.want {
				t.Errorf("%d failed deletes: reported gave up = %v; want %v", tc.failures, gaveUp(), tc.want)
			}
		}
	})
}

// A create whose outcome is unknown (an answer that is not a refusal, an answer lost,
// an operation still running when the run gives up), followed by a delete that finds
// nothing, may still make a sandbox that bills: the run is charged as one whose delete
// gave up. A refusal, a create never sent and a delete that removed the sandbox are
// not charged, and a create never sent is not deleted either.
func TestDockerCloudChargesACreateWhoseOutcomeIsUnknown(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		for _, tc := range []struct {
			name    string
			set     func(*dcFake)
			timeout time.Duration
			charged bool
			deletes bool
			// restDeletes is deletes on REST, which deletes only what a read finds:
			// a DELETE goes out only for a sandbox that exists.
			restDeletes bool
		}{
			{"refused", func(f *dcFake) { f.createStatus = http.StatusTooManyRequests; f.deleteNotFound = true }, 0, false, true, false},
			{"unavailable", func(f *dcFake) {
				f.createStatus, f.createCode, f.deleteNotFound = http.StatusServiceUnavailable, "unavailable", true
			}, 0, true, true, false},
			{"internal", func(f *dcFake) {
				f.createStatus, f.createCode, f.deleteNotFound = http.StatusInternalServerError, "internal", true
			}, 0, true, true, false},
			{"already exists", func(f *dcFake) {
				f.createStatus, f.createCode, f.deleteNotFound = http.StatusConflict, "already_exists", true
			}, 0, true, true, false},
			{"answer lost", func(f *dcFake) { f.createDrop, f.deleteNotFound = true, true }, 0, true, true, false},
			{"still running, delete finds nothing", func(f *dcFake) {
				f.opPending, f.opNeverDone, f.waitUnimpl, f.deleteNotFound = true, true, true, true
			}, 700 * time.Millisecond, true, true, false},
			{"still running, delete removes it", func(f *dcFake) {
				f.opPending, f.opNeverDone, f.waitUnimpl = true, true, true
			}, 700 * time.Millisecond, false, true, true},
			{"never sent", func(f *dcFake) { f.refuseExchange = true }, 0, false, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newDCFakeAPI(t, api)
				tc.set(f)
				d := f.provider()
				base := context.Background()
				if tc.timeout > 0 {
					var cancel context.CancelFunc
					base, cancel = context.WithTimeout(base, tc.timeout)
					defer cancel()
				}
				ctx, gaveUp := WatchTeardown(base)
				if _, err := d.create(ctx, 10*time.Second); err == nil {
					t.Fatal("create succeeded")
				}
				if gaveUp() != tc.charged {
					t.Errorf("charged as a delete that gave up = %v; want %v", gaveUp(), tc.charged)
				}
				wantDeletes := tc.deletes
				if api == dcAPIREST {
					wantDeletes = tc.restDeletes
					// Where Connect deletes by name, REST must still have looked.
					if tc.deletes && f.called(dcProcListSandboxes)+f.called(dcProcGetSandbox) == 0 {
						t.Error("no lookup for a sandbox the create may have made")
					}
				}
				if got := f.called(dcProcDeleteSandbox) > 0; got != wantDeletes {
					t.Errorf("sent a delete = %v; want %v", got, wantDeletes)
				}
				if d.leases.Len() != 0 {
					t.Errorf("%d names left tracked; the reconciler could never reap a late sandbox", d.leases.Len())
				}
			})
		}
	})
}

// A create answer that names its sandbox under another name than the one requested is
// not the create's: its ID is used neither for the run nor for the delete (round-3
// review: the ID was adopted, then deleted, though it could be another run's sandbox),
// and since what this create made cannot be accounted for, the run is charged as one
// whose delete gave up unless the delete by its own name removes it.
func TestDockerCloudCreateDoesNotAdoptAForeignSandbox(t *testing.T) {
	f := newDCFake(t)
	f.reportedName = "plimsoll-someone-else"
	f.exec = func([]string) (int, string, string) {
		t.Fatal("code ran in a sandbox named for another create")
		return 0, "", ""
	}
	ctx, gaveUp := WatchTeardown(context.Background())
	if _, err := f.provider().RunJavaScript(ctx, Request{Code: "1"}); err == nil || !strings.Contains(err.Error(), "reports name") {
		t.Fatalf("err = %v, want the name mismatch", err)
	}
	byName := false
	for _, d := range f.deletes {
		ref, _ := d["sandbox"].(map[string]any)
		if ref["id"] != nil {
			t.Fatalf("deleted by the foreign sandbox's ID: %v", d)
		}
		byName = byName || ref["name"] == f.lastName()
	}
	if !byName {
		t.Fatalf("no delete by this create's own name: %v", f.deletes)
	}
	// This stand-in keeps the sandbox under the requested name, so the delete by name
	// found and removed it: nothing is left billing, and nothing is charged as given up.
	if gaveUp() {
		t.Fatal("charged as given up though the delete by name removed the sandbox")
	}
}

// An artifact selection that did not finish is not an empty one: the run is
// runner_failed with its steps kept, never completed with no artifacts (review,
// 2026-10-24).
func TestDockerCloudUnfinishedArtifactSelectionIsARunnerFailure(t *testing.T) {
	t.Parallel()
	eachDCAPI(t, func(t *testing.T, api string) {
		f := newDCFakeAPI(t, api)
		f.files = map[string][]byte{"/tmp/plimsoll-project/out.txt": []byte("x")}
		f.selectExit = 137
		res, err := f.provider().RunProject(context.Background(), ProjectRequest{
			Files: []File{{Path: "a", Content: "a"}}, Steps: []string{"true"}, Artifacts: []string{"out.txt"},
		})
		if err != nil || res.Outcome != ProjectOutcomeRunnerFailed || len(res.Steps) != 1 || len(res.Artifacts) != 0 {
			t.Fatalf("a selection killed by a signal: %+v, err %v; want runner_failed with the step and no artifact", res, err)
		}
	})
}

func TestSelectorAnswerBelievesOnlyAFinishedSelection(t *testing.T) {
	answer := "a.txt\x00/w/a.txt\x00"
	if got, err := selectorAnswer(answer, 0, false, []string{"a.txt"}); err != nil || len(got) != 1 {
		t.Fatalf("a finished selection: %v, %v", got, err)
	}
	for _, c := range []struct {
		exit int
		cut  bool
	}{{1, false}, {137, false}, {0, true}} {
		if _, err := selectorAnswer(answer, c.exit, c.cut, []string{"a.txt"}); err == nil {
			t.Errorf("exit %d, cut %v: believed", c.exit, c.cut)
		}
	}
}

// A store image's digest is the OCI form, lower case: upper case was accepted and
// lower-cased until 2026-11-18 (providerkit.PinnedDigest is the one rule now).
func TestStoreImageDigestIsLowerCase(t *testing.T) {
	lower := "tmpl_abc@sha256:" + strings.Repeat("ab", 32)
	if id, digest, err := parseStoreImage(lower); err != nil || id != "tmpl_abc" || digest != lower[len("tmpl_abc@"):] {
		t.Fatalf("parseStoreImage(%q) = %q, %q, %v", lower, id, digest, err)
	}
	for _, bad := range []string{"tmpl_abc@sha256:" + strings.Repeat("AB", 32), "tmpl_abc@sha256:" + strings.Repeat("ab", 16) + strings.Repeat("AB", 16)} {
		if _, _, err := parseStoreImage(bad); err == nil || !strings.Contains(err.Error(), "lower-case") {
			t.Errorf("parseStoreImage(%q) = %v, want refused for upper-case hexadecimal", bad, err)
		}
	}
}

// A stop waits for the sandboxes of the runs still in flight, and names what it leaves: the
// provider had no Drain, so the daemon neither waited nor said anything.
func TestDockerCloudDrainWaitsForRunsInFlightAndNamesThem(t *testing.T) {
	d := newDCFake(t).provider()
	d.leases.Track("plsm-x")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := d.Drain(ctx); err == nil || !strings.Contains(err.Error(), "plsm-x") {
		t.Fatalf("Drain = %v; want the sandbox it leaves named", err)
	}
	done := make(chan error, 1)
	go func() { done <- d.Drain(t.Context()) }()
	d.leases.Untrack("plsm-x")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
