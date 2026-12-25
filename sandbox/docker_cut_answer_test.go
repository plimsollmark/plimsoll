package sandbox

import (
	"context"
	"testing"
	"time"
)

// TestDockerCutAnswerBreaksOffForTheGuest (hunt-quality-582, 583): in a real container, an
// event stream that the API breaks off in the middle rejects in the injected client, over the
// broker's socket, and in Node's own fetch, over the local address and plimsoll's forwarder;
// a whole one arrives whole by both.
func TestDockerCutAnswerBreaksOffForTheGuest(t *testing.T) {
	t.Parallel()
	d := testDocker()
	requireSnippetImage(t, d)
	shippedSeccomp(t, d)
	api, goOn := cutAPI(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { // every answer goes on at once
		for {
			select {
			case goOn <- struct{}{}:
			case <-ctx.Done():
				return
			}
		}
	}()
	res, err := d.RunJavaScript(ctx, Request{
		Code: `const say = (name, p) => p.then((t) => console.log(name, "whole", JSON.stringify(t)), (e) => console.log(name, "broken:", e.message));
async function main() {
  for (const path of ["/v1/whole", "/v1/broken"]) {
    await say("host.get " + path, host.get(path));
    await say("fetch " + path, fetch(process.env.API_ORIGIN + path).then((r) => r.text()));
  }
}
main();`,
		Grant: &HostAPIGrant{
			BaseURL: api.URL, Allow: []HostRoute{{Method: "GET", Path: "/v1/*"}},
			Minter: StaticToken("cut-answer-key"), SDKEnv: map[string]string{"API_ORIGIN": "{origin}"},
		},
		Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = `host.get /v1/whole whole "data: Give 5 mg daily\n\ndata: [DONE]\n\n"
fetch /v1/whole whole "data: Give 5 mg daily\n\ndata: [DONE]\n\n"
host.get /v1/broken broken: host api answer broke off before its end
fetch /v1/broken broken: terminated
`
	if res.ExitCode != 0 || res.Stdout != want {
		t.Fatalf("exit %d, the guest printed:\n%s%s\nwant:\n%s", res.ExitCode, res.Stdout, res.Stderr, want)
	}
}
