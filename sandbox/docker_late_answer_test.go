package sandbox

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// lateClient sends each of the four calls of TestBrokerDeliversALateAnswerWhole at once
// and prints what each got and after how many whole seconds.
const lateClient = `import http.client, os, threading, time, urllib.parse
at = urllib.parse.urlsplit(os.environ["OPENAI_BASE_URL"])
def call(name, method, path, ctype=None, body=None):
    started = time.monotonic()
    try:
        c = http.client.HTTPConnection(at.hostname, at.port, timeout=100)
        c.request(method, path, body=body, headers={"Content-Type": ctype} if ctype else {})
        r = c.getresponse()
        got = "%d %s" % (r.status, r.read().decode().strip().splitlines()[-1])
    except Exception as e:
        got = repr(e)
    print(name, got, "after %ds" % (time.monotonic() - started), flush=True)
part = b'--x\r\nContent-Disposition: form-data; name="file"; filename="a"\r\n\r\n' + b"a" * (2 << 20) + b"\r\n--x--\r\n"
calls = [
    ("GET", "GET", "/v1/item"),
    ("STREAM", "GET", "/v1/stream"),
    ("UPLOAD", "POST", "/v1/files", "multipart/form-data; boundary=x", part),
    ("JSON", "POST", "/v1/json", "application/json", b'{"a":1}'),
]
threads = [threading.Thread(target=call, args=c) for c in calls]
[t.start() for t in threads]
[t.join() for t in threads]
`

// TestDockerLateAnswersArriveWhole: in a real container, at the broker's real limits, an
// API that takes 35 s (more than the broker's server gives a request to be read, 10 s, or
// answered, 30 s) has its answer delivered whole to a GET, a GET event stream, an upload
// with a declared length and a JSON POST (hunt-quality-450).
func TestDockerLateAnswersArriveWhole(t *testing.T) {
	t.Parallel()
	d := testDocker()
	d.ProjectImage = pythonProjectImage
	requireProjectImage(t, d)
	shippedSeccomp(t, d)
	const wait = 35 * time.Second
	grant := lateGrant(lateAPI(t, wait).URL)
	grant.Minter = StaticToken("late-answer-key")
	grant.SDKEnv = map[string]string{"OPENAI_BASE_URL": "{origin}"}
	res, err := d.RunProject(context.Background(), ProjectRequest{
		Files:   []File{{Path: "main.py", Content: lateClient}},
		Steps:   []string{"python3 main.py"},
		Grant:   grant,
		Timeout: 100 * time.Second,
	})
	if err != nil {
		t.Fatalf("RunProject: %v", err)
	}
	if res.Outcome != ProjectOutcomeCompleted || len(res.Steps) != 1 {
		t.Fatalf("outcome %v (%s): %+v", res.Outcome, res.Detail, res.Steps)
	}
	lines := strings.Split(strings.TrimSpace(res.Steps[0].Stdout), "\n")
	slices.Sort(lines)
	t.Logf("the guest got:\n%s", strings.Join(lines, "\n"))
	for i, want := range []string{`GET 200 {"read":0} after 35s`, `JSON 200 {"read":7} after 35s`, `STREAM 200 data: [DONE] after 35s`, `UPLOAD 200 {"read":2097`} {
		if i >= len(lines) || !strings.HasPrefix(lines[i], want) {
			t.Errorf("the guest's answers lack %q", want)
		}
	}
	if res.CallTrace.Len() != 4 {
		t.Fatalf("trace = %+v, want the four calls", res.CallTrace)
	}
	for _, row := range res.CallTrace.Calls {
		if row.Status != 200 || !row.Delivered {
			t.Errorf("row %s: want 200, delivered", fmt.Sprintf("%+v", row))
		}
	}
}
