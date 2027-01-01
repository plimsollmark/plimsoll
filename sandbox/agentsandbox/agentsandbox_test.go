package agentsandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/tiercheck"
)

func TestConfigRefuses(t *testing.T) {
	good := Config{APIServer: "https://k8s.example:6443", CAFile: "ca", TokenFile: "tok", Namespace: "default", WarmPool: "pool",
		RuntimeClass: "gvisor", Image: fakeImage, RequirePinnedImage: true, SandboxdToken: fakeToken, SandboxdCAFile: "sandboxd-ca", SandboxdTrustDomain: fakeTrustDomain}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Config){
		"cleartext API":       func(c *Config) { c.APIServer = "http://k8s.example" },
		"API with a path":     func(c *Config) { c.APIServer = "https://k8s.example/x" },
		"API with userinfo":   func(c *Config) { c.APIServer = "https://u:p@k8s.example" },
		"no CA":               func(c *Config) { c.CAFile = "" },
		"bad namespace":       func(c *Config) { c.Namespace = "Default" },
		"path in a pool name": func(c *Config) { c.WarmPool = "../pool" },
		"unpinned image":      func(c *Config) { c.Image = "plimsoll/sandbox-agentsandbox:dev" },
		"upper-case digest":   func(c *Config) { c.Image = "plimsoll/sandbox-agentsandbox" + "@sha256:" + strings.Repeat("AB", 32) },
		"no name":             func(c *Config) { c.Image = "@sha256:" + strings.Repeat("1", 64) },
		"short token":         func(c *Config) { c.SandboxdToken = "short" },
		"token with a space":  func(c *Config) { c.SandboxdToken = strings.Repeat("a", 20) + " " + strings.Repeat("b", 20) },
		"no sandboxd CA":      func(c *Config) { c.SandboxdCAFile = "" },
		"an address as name":  func(c *Config) { c.SandboxdServerName = "10.0.0.1" },
		"no trust domain":     func(c *Config) { c.SandboxdTrustDomain = "" },
	} {
		c := good
		edit(&c)
		if c.validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A snippet and a project each claim a sandbox, run as the guest through sandboxd with
// plimsoll's token, and delete their claim after.
func TestRunsClaimRunAndDelete(t *testing.T) {
	p, api, sd := testProvider(t)
	ctx := context.Background()
	if err := p.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	if p.IsolationClass() != sandbox.IsolationKernel {
		t.Fatalf("tier %s", p.IsolationClass())
	}
	res, err := p.RunJavaScript(ctx, sandbox.Request{Code: "console.log(1)", MinimumIsolation: sandbox.IsolationKernel})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "out:console.log(1)" || res.ExitCode != 0 {
		t.Fatalf("snippet %+v", res)
	}
	tiercheck.Stated(t, "snippet", res.Isolation, p.IsolationClass())
	// Every result names the pod that ran it, from the provider's own read of the pod.
	if !strings.HasPrefix(res.Instance, "k8s-pod-uid:pod-uid-") {
		t.Fatalf("snippet instance %q", res.Instance)
	}
	pr, err := p.RunProject(ctx, sandbox.ProjectRequest{Files: []sandbox.File{{Path: "main.js", Content: "1"}}, Steps: []string{"node main.js"}})
	if err != nil {
		t.Fatal(err)
	}
	if pr.Outcome != sandbox.ProjectOutcomeCompleted || len(pr.Steps) != 1 || string(pr.Steps[0].Stdout) != "ran node main.js" {
		t.Fatalf("project %+v", pr)
	}
	tiercheck.Stated(t, "project", pr.Isolation, p.IsolationClass())
	if !strings.HasPrefix(pr.Instance, "k8s-pod-uid:pod-uid-") || pr.Instance == res.Instance {
		t.Fatalf("project instance %q (the snippet's was %q; each run claims its own pod)", pr.Instance, res.Instance)
	}
	// And the image its pod ran, by digest, which the signed record states as its
	// environment: a completed project returned the runner's report without it.
	if image := "agentsandbox-image:sha256:" + strings.Repeat("1", 64); res.EnvironmentIdentity != image || pr.EnvironmentIdentity != image {
		t.Fatalf("environment: snippet %q, project %q, want %q", res.EnvironmentIdentity, pr.EnvironmentIdentity, image)
	}
	drained(t, p)
	sd.mu.Lock()
	defer sd.mu.Unlock()
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.claims) != 0 || len(api.deleted) != 2 {
		t.Fatalf("claims left %d, deleted %v", len(api.claims), api.deleted)
	}
	for _, c := range api.created {
		if c.Spec.WarmPoolRef.Name != "pool" || c.Spec.Lifecycle == nil || c.Spec.Lifecycle.ShutdownPolicy != "Delete" ||
			c.Meta.Labels[runLabel] != "1" || c.Meta.Labels[instanceLabel] != p.instance || c.Meta.Labels[lifetimeLabel] == "" {
			t.Fatalf("claim %+v", c)
		}
	}
	for i, argv := range sd.starts {
		if sd.auth[i] != "Bearer "+fakeToken || argv[0] != setprivPath || !slices.Contains(argv, "--reuid=61000") ||
			!slices.Contains(argv, "--no-new-privs") || !slices.Contains(argv, "-i") {
			t.Fatalf("start %d: %q with %q", i, argv, sd.auth[i])
		}
	}
}

// Every way a claimed pod can fall short is refused before sandboxd is called, not
// dispatched, and the claim is still deleted.
func TestReadBackRefuses(t *testing.T) {
	escalate := true
	cases := map[string]struct {
		pod    func(*pod)
		policy func(*[]networkPolicy)
		want   string
	}{
		"another runtime class": {pod: func(p *pod) { rc := "runc"; p.Spec.RuntimeClassName = &rc }, want: "runtime class"},
		"an API token mounted":  {pod: func(p *pod) { p.Spec.AutomountServiceAccountToken = nil }, want: "automountServiceAccountToken"},
		"the node's network":    {pod: func(p *pod) { p.Spec.HostNetwork = true }, want: "node's network"},
		"the cluster's DNS":     {pod: func(p *pod) { p.Spec.DNSPolicy = "ClusterFirst" }, want: "DNS"},
		"a search domain":       {pod: func(p *pod) { p.Spec.DNSConfig.Searches = []string{"lan"} }, want: "DNS"},
		"a debug container":     {pod: func(p *pod) { p.Spec.EphemeralContainers = []json.RawMessage{json.RawMessage(`{}`)} }, want: "ephemeral"},
		"a second container":    {pod: func(p *pod) { p.Spec.Containers = append(p.Spec.Containers, p.Spec.Containers[0]) }, want: "containers"},
		"a host path": {pod: func(p *pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, volume{"name": json.RawMessage(`"h"`), "hostPath": json.RawMessage(`{}`)})
		}, want: "emptyDir"},
		"NET_ADMIN": {pod: func(p *pod) {
			c := p.Spec.Containers[0].SecurityContext.Capabilities
			c.Add = append(c.Add, "NET_ADMIN")
		}, want: "capability"},
		"privilege escalation":      {pod: func(p *pod) { p.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &escalate }, want: "allowPrivilegeEscalation"},
		"another token":             {pod: func(p *pod) { p.Spec.Containers[0].Command[4] = "--auth-token-sha256=" + digestOf("other") }, want: "another token"},
		"no token":                  {pod: func(p *pod) { p.Spec.Containers[0].Command = p.Spec.Containers[0].Command[:4] }, want: "0 --auth-token-sha256"},
		"another command":           {pod: func(p *pod) { p.Spec.Containers[0].Command[0] = "/bin/sh" }, want: "command"},
		"a token file":              {pod: func(p *pod) { p.Spec.Containers[0].Args = []string{"--auth-token-file=/t"} }, want: "file"},
		"another gRPC port":         {pod: func(p *pod) { p.Spec.Containers[0].Command[3] = "--grpc-port=9090" }, want: "gRPC port"},
		"sandboxd as the command":   {pod: func(p *pod) { p.Spec.Containers[0].Command[0] = sandboxdPath }, want: "TLS terminator"},
		"sandboxd on every address": {pod: func(p *pod) { p.Spec.Containers[0].Command[2] = "--listen-host=0.0.0.0" }, want: "listen on 127.0.0.1 alone"},
		"no listen host": {pod: func(p *pod) {
			c := p.Spec.Containers[0].Command
			p.Spec.Containers[0].Command = append(c[:2:2], c[3:]...)
		}, want: "exactly one --listen-host"},
		"a second listen host": {pod: func(p *pod) { p.Spec.Containers[0].Args = []string{"-listen-host=127.0.0.1"} }, want: "exactly one --listen-host"},
		"no key volume": {pod: func(p *pod) {
			p.Spec.Volumes = p.Spec.Volumes[:1]
			p.Spec.Containers[0].VolumeMounts = p.Spec.Containers[0].VolumeMounts[:1]
		}, want: "0 key volumes"},
		"two key volumes": {pod: func(p *pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, volume{"name": json.RawMessage(`"tls2"`), "csi": p.Spec.Volumes[1]["csi"]})
		}, want: "2 key volumes"},
		// The shared key of earlier releases: one Secret mounted into every pod.
		"the shared Secret instead": {pod: func(p *pod) {
			p.Spec.Volumes[1] = volume{"name": json.RawMessage(`"sandboxd-tls"`), "secret": json.RawMessage(`{"secretName":"plimsoll-sandboxd-tls","defaultMode":256}`)}
		}, want: "0 key volumes"},
		"the shared Secret beside it": {pod: func(p *pod) {
			p.Spec.Volumes = append(p.Spec.Volumes, volume{"name": json.RawMessage(`"old-tls"`), "secret": json.RawMessage(`{"secretName":"plimsoll-sandboxd-tls","defaultMode":256}`)})
		}, want: "not an emptyDir"},
		"another CSI driver":    {pod: func(p *pod) { keyRaw(p, `{"driver":"secrets-store.csi.k8s.io","readOnly":true}`) }, want: "of driver"},
		"a writable CSI volume": {pod: func(p *pod) { keyRaw(p, `{"driver":"csi.cert-manager.io","readOnly":false}`) }, want: "readOnly: true"},
		"no readOnly":           {pod: func(p *pod) { keyRaw(p, `{"driver":"csi.cert-manager.io"}`) }, want: "readOnly: true"},
		"a filesystem type":     {pod: func(p *pod) { keyRaw(p, `{"driver":"csi.cert-manager.io","readOnly":true,"fsType":"ext4"}`) }, want: "only driver, readOnly and volumeAttributes"},
		"a node publish secret": {pod: func(p *pod) {
			keyRaw(p, `{"driver":"csi.cert-manager.io","readOnly":true,"nodePublishSecretRef":{"name":"x"}}`)
		}, want: "only driver, readOnly and volumeAttributes"},
		"the key volume beside a dir": {pod: func(p *pod) { p.Spec.Volumes[1]["emptyDir"] = json.RawMessage(`{}`) }, want: "another source"},
		"the key mounted writable":    {pod: func(p *pod) { p.Spec.Containers[0].VolumeMounts[1].ReadOnly = false }, want: "mount it whole and read-only"},
		"the key mounted in /work":    {pod: func(p *pod) { p.Spec.Containers[0].VolumeMounts[1].MountPath = "/work/tls" }, want: "mount it whole and read-only"},
		"the key mounted by subPath":  {pod: func(p *pod) { p.Spec.Containers[0].VolumeMounts[1].SubPath = "tls.key" }, want: "mount it whole and read-only"},
		"the key mounted twice": {pod: func(p *pod) {
			m := p.Spec.Containers[0].VolumeMounts
			p.Spec.Containers[0].VolumeMounts = append(m, m[1])
		}, want: "mounted 2 times"},
		"a volume over the key's directory": {pod: func(p *pod) { scratchAt(p, "/etc/plimsoll") }, want: "root-only directory"},
		"a volume over /etc":                {pod: func(p *pod) { scratchAt(p, "/etc") }, want: "root-only directory"},
		"a volume beside the key":           {pod: func(p *pod) { scratchAt(p, "/etc/plimsoll/other") }, want: "root-only directory"},
		"the token after --": {pod: func(p *pod) {
			c := p.Spec.Containers[0].Command
			p.Spec.Containers[0].Command = append(c[:4:4], "--", c[4])
		}, want: "not a --name=value"},
		"the token as another flag's value": {pod: func(p *pod) {
			c := p.Spec.Containers[0].Command
			p.Spec.Containers[0].Command = append(c[:4:4], "--metadata-env-prefix", c[4])
		}, want: "not a --name=value"},
		"a positional argument": {pod: func(p *pod) { p.Spec.Containers[0].Args = []string{"serve"} }, want: "not a --name=value"},
		// finding release-58: a flag the pinned sandboxd does not take, as a later one might
		"an unknown flag":               {pod: func(p *pod) { p.Spec.Containers[0].Args = []string{"--allow-unauthenticated=true"} }, want: "does not take"},
		"an unknown single-dash flag":   {pod: func(p *pod) { p.Spec.Containers[0].Args = []string{"-allow-unauthenticated=true"} }, want: "does not take"},
		"a known flag in another case":  {pod: func(p *pod) { p.Spec.Containers[0].Args = []string{"--Root-Dir=/work"} }, want: "does not take"},
		"the default termination log":   {pod: func(p *pod) { p.Spec.Containers[0].TerminationMessagePath = defaultTerminationLog }, want: "terminationMessagePath"},
		"no termination log path":       {pod: func(p *pod) { p.Spec.Containers[0].TerminationMessagePath = "" }, want: "terminationMessagePath"},
		"a termination log in a volume": {pod: func(p *pod) { p.Spec.Containers[0].TerminationMessagePath = "/work/log" }, want: "inside /work"},
		"a termination log in /tmp":     {pod: func(p *pod) { p.Spec.Containers[0].TerminationMessagePath = "/tmp/log" }, want: "inside /tmp"},
		"an unclean termination log":    {pod: func(p *pod) { p.Spec.Containers[0].TerminationMessagePath = "/root/../tmp/log" }, want: "clean absolute"},
		"another memory limit":          {pod: func(p *pod) { p.Spec.Containers[0].Resources.Limits["memory"] = "1Gi" }, want: "memory"},
		"another image digest":          {pod: func(p *pod) { p.Status.ContainerStatuses[0].ImageID = "x@sha256:" + strings.Repeat("2", 64) }, want: "pinned"},
		"another sandbox's pod":         {pod: func(p *pod) { p.Meta.OwnerReferences[0].UID = "other" }, want: "not a running pod"},
		"a pod being deleted":           {pod: func(p *pod) { now := time.Now(); p.Meta.DeletionTimestamp = &now }, want: "not a running pod"},
		"another pod IP":                {pod: func(p *pod) { p.Status.PodIP = "10.244.0.99" }, want: "IP"},
		"a policy with egress": {policy: func(ps *[]networkPolicy) {
			var np networkPolicy
			np.Meta.Name = "open"
			np.Meta.UID = "open-uid"
			np.Spec.PodSelector.MatchExpressions = append(np.Spec.PodSelector.MatchExpressions, struct {
				Key      string   `json:"key"`
				Operator string   `json:"operator"`
				Values   []string `json:"values,omitempty"`
			}{Key: "agents.x-k8s.io/sandbox-template-ref-hash", Operator: "Exists"})
			np.Spec.Egress = []json.RawMessage{json.RawMessage(`{}`)}
			*ps = append(*ps, np)
		}, want: "allows egress"},
		"no policy denies egress":                   {policy: func(ps *[]networkPolicy) { (*ps)[0].Spec.PolicyTypes = []string{"Ingress"} }, want: "denies the pod's egress"},
		"ingress from anywhere":                     {policy: func(ps *[]networkPolicy) { (*ps)[0].Spec.Ingress[0].From = nil }, want: "every source"},
		"ingress to the file API":                   {policy: func(ps *[]networkPolicy) { (*ps)[0].Spec.Ingress[0].Ports[0].Port = json.RawMessage(`8080`) }, want: "8080"},
		"ingress to sandboxd behind the terminator": {policy: func(ps *[]networkPolicy) { (*ps)[0].Spec.Ingress[0].Ports[0].Port = json.RawMessage(`9091`) }, want: "9091"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p, api, sd := testProvider(t)
			api.podHook = c.pod
			if c.policy != nil {
				c.policy(&api.policies)
			}
			_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
			if err == nil || !strings.Contains(err.Error(), c.want) || refusal(err) != sandbox.RefusalEnvironment {
				t.Fatalf("got %v", err)
			}
			drained(t, p)
			if len(sd.starts) != 0 || len(api.claims) != 0 {
				t.Fatalf("sandboxd called %d times, %d claims left", len(sd.starts), len(api.claims))
			}
		})
	}
}

// A policy elsewhere in the namespace that does not select the pod is not judged.
func TestAnUnrelatedPolicyIsIgnored(t *testing.T) {
	p, api, _ := testProvider(t)
	var np networkPolicy
	np.Meta.Name = "other-template"
	np.Meta.UID = "other-template-uid"
	np.Spec.PodSelector.MatchLabels = map[string]string{"agents.x-k8s.io/sandbox-template-ref-hash": "different"}
	np.Spec.Egress = []json.RawMessage{json.RawMessage(`{}`)}
	api.policies = append(api.policies, np)
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Fatal(err)
	}
	drained(t, p)
}

// The tier is the runtime class's handler: runc is the container tier, so a kernel floor
// is refused before any claim; a handler plimsoll has not tested is refused outright.
func TestTheHandlerDecidesTheTier(t *testing.T) {
	p, api, _ := testProvider(t)
	api.handler = "runc"
	runtimeDefault(api)
	if err := p.Preflight(context.Background()); err != nil || p.IsolationClass() != sandbox.IsolationContainer {
		t.Fatalf("runc: %v, %s", err, p.IsolationClass())
	}
	_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1", MinimumIsolation: sandbox.IsolationKernel})
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) || len(api.created) != 0 {
		t.Fatalf("kernel floor on runc: %v, %d claims", err, len(api.created))
	}
	if res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil || res.Isolation != sandbox.IsolationContainer {
		t.Fatalf("no floor on runc: %+v, %v", res, err)
	}
	api.handler = "kata-qemu"
	if err := p.Preflight(context.Background()); err == nil || p.IsolationClass() != sandbox.IsolationUnknown {
		t.Fatalf("kata: %v, %s", err, p.IsolationClass())
	}
	drained(t, p)
}

// Each claimed pod tries the network from inside, in its tier check, before any code is sent:
// a pod the warm pool has just made can connect out before its network policy takes hold
// (live on kind with kindnet, 2026-12-11: 1.1.1.1:443, the node's kubelet and the API server
// answered a fresh pod). A pod any of whose attempts was answered (an open connection, or a
// refusal, which is an answer from outside), one whose check left a target untried, or one
// the API server states no node address for, is refused, not dispatched, with nothing of the
// run's sent. The attempts are the public addresses and the node's kubelet at that address.
func TestEachPodIsRefusedWhenItsEgressIsOpen(t *testing.T) {
	node := net.JoinHostPort(fakeNodeIP, kubeletPort)
	for name, c := range map[string]struct {
		answer, want string
		noNode       bool
	}{
		"a public address answered":  {answer: egressLine(podEgressTargets(fakeNodeIP), map[string]string{"1.1.1.1:443": "open"}), want: "tcp 1.1.1.1:443 open"},
		"the node's kubelet refused": {answer: egressLine(podEgressTargets(fakeNodeIP), map[string]string{node: "ECONNREFUSED"}), want: "tcp " + node + " ECONNREFUSED"},
		"the node's kubelet untried": {answer: egressLine(publicEgressTargets, nil), want: "did not try " + node},
		"no attempts":                {answer: "egress {}\n", want: "did not try"},
		"no node address":            {noNode: true, want: "no node address"},
		"no egress line":             {answer: "", want: "tier check exited"},
	} {
		t.Run(name, func(t *testing.T) {
			p, api, sd := testProvider(t)
			sd.egressAnswer = c.answer
			if c.noNode {
				api.nodeAddress = ""
			}
			checks := 1
			if c.noNode {
				checks = 0 // refused at the read-back, before the tier check
			}
			_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
			if err == nil || refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), c.want) || sd.tierChecks != checks || len(sd.starts) != 0 {
				t.Fatalf("a snippet: %v; %d tier checks, %d starts", err, sd.tierChecks, len(sd.starts))
			}
			_, err = p.RunProject(context.Background(), sandbox.ProjectRequest{Files: []sandbox.File{{Path: "a.js", Content: "1"}}, Steps: []string{"node a.js"}})
			if err == nil || refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), c.want) || sd.tierChecks != 2*checks || len(sd.starts) != 0 {
				t.Fatalf("a project: %v; %d tier checks, %d starts", err, sd.tierChecks, len(sd.starts))
			}
			drained(t, p)
		})
	}
	p, _, sd := testProvider(t)
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil || len(sd.starts) != 1 {
		t.Fatalf("a closed pod: %v; %d starts", err, len(sd.starts))
	}
	// The targets are plimsolld's: the public addresses and the node's kubelet at the address
	// the API server states, not the API server's own address, which the pod never needs.
	if want, _ := json.Marshal(append(slices.Clone(publicEgressTargets), node)); sd.egressTargets != string(want) {
		t.Fatalf("the tier check's targets %s, want %s", sd.egressTargets, want)
	}
	drained(t, p)
}

// hunt-security-96. On a network plugin whose pod gateway is not
// the node (Calico gives every pod the link-local gateway 169.254.1.1, an address no host
// holds, answered by proxy ARP), a "node's kubelet" target taken from the gateway the pod
// reports (the check's first form) never reaches the node: a connection there goes unanswered whether or not
// the network policy is in force. On a cluster with no route to the internet the public
// addresses go unanswered too, and the check passes a pod whose policy has not taken hold.
// The API server states the node's own address (the pod's status.hostIP, the node's
// InternalIP); the check must try that, so a pod that can reach its node's kubelet is
// refused. This fake answers only the node's own address, as such a cluster would.
func TestTheTierCheckTriesTheNodesOwnAddressNotOnlyThePodsGateway(t *testing.T) {
	const nodeIP = "172.24.0.2"
	p, api, sd := testProvider(t)
	api.nodeAddress = nodeIP
	sd.egressFor = func(cmd []string) string {
		e := map[string]string{"tcp 169.254.1.1:10250": "timeout"}
		for _, t := range publicEgressTargets {
			e["tcp "+t] = "timeout"
		}
		if strings.Contains(strings.Join(cmd, "\x00"), nodeIP) {
			e["tcp "+nodeIP+":10250"] = "open" // the policy is not in force, so the node's kubelet answers
		}
		b, _ := json.Marshal(e)
		return "egress " + string(b) + "\n"
	}
	_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if err == nil || refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), "tcp "+nodeIP+":10250 open") || len(sd.starts) != 0 {
		t.Fatalf("a pod that can reach its node's kubelet at %s: %v; %d starts (want refused, none)", nodeIP, err, len(sd.starts))
	}
	drained(t, p)
}

// Each claimed pod is held to its tier from inside before any code is sent: a node can map
// the runsc handler to another runtime, which the API does not show (live on kind, a run was
// signed at the kernel tier on the host's kernel until this check). The check runs first, as
// the guest; a pod whose kernel log is not gVisor's boot line, a runc pod with no seccomp
// filter, or a check that answers anything else is refused, not dispatched, with nothing of
// the run's sent.
func TestEachPodIsHeldToItsTier(t *testing.T) {
	cases := []struct {
		name, handler, answer, want string
	}{
		{"the host's kernel under a runsc handler", "runsc", "kernel [    0.000000] Linux version 6.6.87.2\nboot " + fakeBoot + "\nSeccomp:\t0\n", "not gVisor's"},
		{"a host log line naming gVisor", "runsc", "kernel [178086.727419] Starting gVisor...\nboot " + fakeBoot + "\nSeccomp:\t0\n", "not gVisor's"},
		{"no kernel log readable under a runsc handler", "runsc", "kernel \nboot " + fakeBoot + "\nSeccomp:\t0\n", "not gVisor's"},
		{"runc with no seccomp filter", "runc", "kernel \nboot " + fakeBoot + "\nSeccomp:\t0\n", "seccomp filter"},
		{"runc with the guest guard's filter alone", "runc", "kernel \nboot " + fakeBoot + "\nSeccomp:\t2\nSeccomp_filters:\t1\n", "the runtime applied none"},
		{"runc with no filter count", "runc", "kernel \nboot " + fakeBoot + "\nSeccomp:\t2\n", "not a count"},
		{"a check that answers one line", "runsc", "kernel [   0.000000] Starting gVisor...\n", "tier check exited"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, api, sd := testProvider(t)
			api.handler = c.handler
			runtimeDefault(api)
			sd.tierAnswer = c.answer
			_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
			if err == nil || refusal(err) != sandbox.RefusalEnvironment || !strings.Contains(err.Error(), c.want) || sd.tierChecks != 1 || len(sd.starts) != 0 {
				t.Fatalf("a snippet: %v; %d tier checks, %d starts", err, sd.tierChecks, len(sd.starts))
			}
			_, err = p.RunProject(context.Background(), sandbox.ProjectRequest{Files: []sandbox.File{{Path: "a.js", Content: "1"}}, Steps: []string{"node a.js"}})
			if err == nil || refusal(err) != sandbox.RefusalEnvironment || sd.tierChecks != 2 || len(sd.starts) != 0 {
				t.Fatalf("a project: %v; %d tier checks, %d starts", err, sd.tierChecks, len(sd.starts))
			}
			drained(t, p)
		})
	}
	p, _, sd := testProvider(t)
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil || sd.tierChecks != 1 || len(sd.starts) != 1 {
		t.Fatalf("gVisor's boot line: %v; %d tier checks, %d starts", err, sd.tierChecks, len(sd.starts))
	}
	drained(t, p)
}

// A template that fails the read-back fails Preflight, so a misconfigured cluster is
// found at startup.
func TestPreflightChecksTheTemplate(t *testing.T) {
	p, api, _ := testProvider(t)
	api.tmplHook = func(s *podSpec) { s.DNSPolicy = "ClusterFirst" }
	if err := p.Preflight(context.Background()); err == nil || !strings.Contains(err.Error(), "template") {
		t.Fatalf("got %v", err)
	}
}

// An API server whose clock is far from this process's would make the claim's own
// shutdown time fall inside its run: the run is refused and the claim deleted.
func TestClockSkewIsRefused(t *testing.T) {
	p, api, sd := testProvider(t)
	api.createdAt = func() time.Time { return time.Now().Add(5 * time.Minute) }
	_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if err == nil || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("got %v", err)
	}
	drained(t, p)
	if len(sd.starts) != 0 || len(api.claims) != 0 {
		t.Fatal("ran or left a claim")
	}
}

// A claim that never becomes ready ends with the caller's own deadline, said as such, and is deleted.
func TestAClaimNeverReady(t *testing.T) {
	p, api, _ := testProvider(t)
	api.neverReady = true
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1"})
	if !errors.Is(err, context.DeadlineExceeded) || sandbox.CapacityLimitOf(err) != sandbox.CapacityDeadline {
		t.Fatalf("got %v", err)
	}
	drained(t, p)
	if len(api.claims) != 0 {
		t.Fatal("the claim was left")
	}
}

// One that is never ready within plimsoll's own start allowance is the provider's capacity refusal, not a deadline.
func TestAClaimNeverReadyWithinTheStartAllowance(t *testing.T) {
	p, api, _ := testProvider(t)
	api.neverReady = true
	p.kube.hc.Transport = roundTrip(func(r *http.Request) (*http.Response, error) { // in memory, so the 30 s pass at once
		w := httptest.NewRecorder()
		api.serve(w, r)
		return w.Result(), nil
	})
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1", Timeout: time.Minute})
		if !errors.Is(err, sandbox.ErrAtCapacity) || sandbox.CapacityLimitOf(err) != sandbox.CapacityProvider || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v", err)
		}
		if took := time.Since(start); took != sandbox.StartAllowance {
			t.Errorf("refused after %v, want %v", took, sandbox.StartAllowance)
		}
		drained(t, p)
	})
	if len(api.claims) != 0 {
		t.Fatal("the claim was left")
	}
}

// A command that does not exit is timed out at the deadline, and its stream is
// cancelled, which is what makes sandboxd kill its process tree. No call carries the
// deadline as Grpc-Timeout: sandboxd's grpc-go server would end the stream on its own
// clock, and a hung command whose stream the server cancelled a moment before this
// process's deadline read as a broken stream (live under gVisor, 2026-10-18).
func TestAHungCommandTimesOut(t *testing.T) {
	p, _, sd := testProvider(t)
	sd.hang = true
	res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "for(;;);", Timeout: 500 * time.Millisecond})
	if err != nil || !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("got %+v, %v", res, err)
	}
	select {
	case <-sd.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream was not cancelled")
	}
	drained(t, p)
	sd.mu.Lock()
	defer sd.mu.Unlock()
	if len(sd.timeouts) == 0 {
		t.Fatal("no call reached sandboxd")
	}
	for _, h := range sd.timeouts {
		if h != "" {
			t.Fatalf("a call sent Grpc-Timeout %q", h)
		}
	}
}

// Output past the cap is dropped and flagged, never annotated.
func TestOutputIsCapped(t *testing.T) {
	p, _, sd := testProvider(t)
	sd.run = func([]string, []byte) (string, string, int32) {
		return strings.Repeat("x", maxOutputBytes+10), "e", 3
	}
	res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if err != nil || len(res.Stdout) != maxOutputBytes || !res.StdoutTruncated || res.StderrTruncated || res.ExitCode != 3 {
		t.Fatalf("got %d bytes, %v, exit %d, %v", len(res.Stdout), res.StdoutTruncated, res.ExitCode, err)
	}
	drained(t, p)
}

// A forged runner report (no valid MAC) is a protocol error, never a result.
func TestAnUnauthenticatedReportIsAProtocolError(t *testing.T) {
	p, _, sd := testProvider(t)
	sd.run = func([]string, []byte) (string, string, int32) {
		return "\nPLIMSOLL-RESULT 2 " + strings.Repeat("0", 64) + "\n{}", "", 0
	}
	pr, err := p.RunProject(context.Background(), sandbox.ProjectRequest{Steps: []string{"true"}})
	if err != nil || pr.Outcome != sandbox.ProjectOutcomeProtocolError {
		t.Fatalf("got %+v, %v", pr, err)
	}
	drained(t, p)
}

func TestGrantsAndModulesAreRefused(t *testing.T) {
	p, api, _ := testProvider(t)
	_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1", Grant: &sandbox.HostAPIGrant{}})
	if !errors.Is(err, sandbox.ErrUnsupported) || refusal(err) != sandbox.RefusalUnsupported {
		t.Fatalf("grant: %v", err)
	}
	if _, err := p.RunModule(context.Background(), sandbox.ModuleRequest{Model: "VanDerPol", Rows: [][]float64{{1}}, EndTime: 1, Step: 0.1}); !errors.Is(err, sandbox.ErrUnsupported) {
		t.Fatalf("module: %v", err)
	}
	if len(api.created) != 0 {
		t.Fatal("a claim was made")
	}
}

// ReconcileOrphans deletes this instance's untracked claims at once, another instance's
// only past its declared lifetime plus the margin once the clocks are measured, and
// never one without a valid declaration.
func TestReconcileOrphans(t *testing.T) {
	p, api, _ := testProvider(t)
	old := time.Now().Add(-time.Hour)
	young := time.Now()
	add := func(name, instance, lifetime string, at time.Time) {
		api.claims[name] = &claim{Meta: objectMeta{Name: name, CreationTimestamp: &at,
			Labels: map[string]string{runLabel: "1", instanceLabel: instance, lifetimeLabel: lifetime}}}
	}
	add("own-untracked", p.instance, "30", young)
	add("other-old", "other", "30", old)
	add("other-young", "other", "30", young)
	add("other-undeclared", "other", "", old)
	p.leases.Track("own-tracked")
	add("own-tracked", p.instance, "30", old)
	if n, err := p.ReconcileOrphans(context.Background()); err != nil || n != 1 {
		t.Fatalf("before the clocks are measured: %d, %v", n, err)
	}
	p.noteSkew(0)
	if n, err := p.ReconcileOrphans(context.Background()); err != nil || n != 1 {
		t.Fatalf("after: %d, %v", n, err)
	}
	slices.Sort(api.deleted)
	if !slices.Equal(api.deleted, []string{"other-old", "own-untracked"}) {
		t.Fatalf("deleted %v", api.deleted)
	}
}

func TestSelectorMatches(t *testing.T) {
	labels := map[string]string{"a": "1", "b": "2"}
	type expr = struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values,omitempty"`
	}
	for _, c := range []struct {
		sel  labelSelector
		want bool
	}{
		{labelSelector{}, true},
		{labelSelector{MatchLabels: map[string]string{"a": "1"}}, true},
		{labelSelector{MatchLabels: map[string]string{"a": "2"}}, false},
		{labelSelector{MatchExpressions: []expr{{Key: "a", Operator: "In", Values: []string{"1", "3"}}}}, true},
		{labelSelector{MatchExpressions: []expr{{Key: "a", Operator: "NotIn", Values: []string{"1"}}}}, false},
		{labelSelector{MatchExpressions: []expr{{Key: "c", Operator: "NotIn", Values: []string{"1"}}}}, true},
		{labelSelector{MatchExpressions: []expr{{Key: "c", Operator: "Exists"}}}, false},
		{labelSelector{MatchExpressions: []expr{{Key: "c", Operator: "DoesNotExist"}}}, true},
	} {
		if got, err := c.sel.matches(labels); err != nil || got != c.want {
			t.Errorf("%+v: %v, %v", c.sel, got, err)
		}
	}
	if _, err := (labelSelector{MatchExpressions: []expr{{Key: "a", Operator: "Gt"}}}).matches(labels); err == nil {
		t.Error("an unknown operator was guessed")
	}
}

func TestQuantities(t *testing.T) {
	for q, want := range map[string]int64{"256Mi": 256 << 20, "1Gi": 1 << 30, "1000": 1000, "2M": 2e6} {
		if got, err := memoryBytes(q); err != nil || got != want {
			t.Errorf("memory %q: %d, %v", q, got, err)
		}
	}
	for q, want := range map[string]int64{"1": 1000, "500m": 500, "0.25": 250, "2": 2000, "1.001": 1001, "63.999": 63999} {
		if got, err := milliCPU(q); err != nil || got != want {
			t.Errorf("cpu %q: %d, %v", q, got, err)
		}
	}
	for _, q := range []string{"", "1Ti", "-1Mi", "x"} {
		if _, err := memoryBytes(q); err == nil {
			t.Errorf("memory %q accepted", q)
		}
	}
	for _, q := range []string{"", "0.0001", "1.0001", "-1", "1.5m"} {
		if _, err := milliCPU(q); err == nil {
			t.Errorf("cpu %q accepted", q)
		}
	}
}

// runtimeDefault gives the template and every pod the runtime's default seccomp profile.
func runtimeDefault(api *fakeAPI) {
	api.tmplHook = func(s *podSpec) {
		s.Containers[0].SecurityContext.SeccompProfile = &seccompProfile{Type: "RuntimeDefault"}
	}
	api.podHook = func(pd *pod) {
		pd.Spec.Containers[0].SecurityContext.SeccompProfile = &seccompProfile{Type: "RuntimeDefault"}
	}
}

// Under runc the guest's system calls reach the host kernel, so a syscall filter is
// required: none, Unconfined, or a container's Unconfined over the pod's default is
// refused; the pod's default alone, or a node profile, is accepted. Under gVisor none is
// required.
func TestRuncNeedsSeccomp(t *testing.T) {
	for _, c := range []struct {
		name     string
		pod, ctr *seccompProfile
		ok       bool
	}{
		{name: "none"},
		{name: "unconfined", ctr: &seccompProfile{Type: "Unconfined"}},
		{name: "unconfined over the pod's default", pod: &seccompProfile{Type: "RuntimeDefault"}, ctr: &seccompProfile{Type: "Unconfined"}},
		{name: "the pod's default", pod: &seccompProfile{Type: "RuntimeDefault"}, ok: true},
		{name: "a node profile", ctr: &seccompProfile{Type: "Localhost", LocalhostProfile: "plimsoll.json"}, ok: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, api, _ := testProvider(t)
			api.handler = "runc"
			api.tmplHook = func(s *podSpec) {
				if c.pod != nil {
					s.SecurityContext = &struct {
						SeccompProfile *seccompProfile `json:"seccompProfile,omitempty"`
					}{SeccompProfile: c.pod}
				}
				s.Containers[0].SecurityContext.SeccompProfile = c.ctr
			}
			err := p.Preflight(context.Background())
			if c.ok != (err == nil) || (!c.ok && !strings.Contains(err.Error(), "seccomp")) {
				t.Fatalf("got %v", err)
			}
		})
	}
	p, _, _ := testProvider(t)
	if err := p.Preflight(context.Background()); err != nil {
		t.Fatalf("gVisor with no profile: %v", err)
	}
}

// Every volume is mounted whole at a distinct clean path, so the smoke test's writable
// set is exactly those paths.
func TestVolumeMountsAreWhole(t *testing.T) {
	for _, c := range []struct {
		name string
		m    volumeMount
		want string
	}{
		{name: "a subPath", m: volumeMount{Name: "work", MountPath: "/data", SubPath: "x"}, want: "subPath"},
		{name: "a relative path", m: volumeMount{Name: "work", MountPath: "data"}, want: "clean absolute"},
		{name: "an unclean path", m: volumeMount{Name: "work", MountPath: "/data/../work2"}, want: "clean absolute"},
		{name: "the root", m: volumeMount{Name: "work", MountPath: "/"}, want: "clean absolute"},
		{name: "the same path twice", m: volumeMount{Name: "work", MountPath: "/work"}, want: "two volumes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, api, _ := testProvider(t)
			api.tmplHook = func(s *podSpec) { s.Containers[0].VolumeMounts = append(s.Containers[0].VolumeMounts, c.m) }
			if err := p.Preflight(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// SANDBOX_DISK_MB bounds the sum of the template's volume size limits; unset, no sum is
// checked (each volume is still sized).
func TestDiskBudgetBoundsTheVolumes(t *testing.T) {
	for _, c := range []struct {
		name   string
		diskMB int
		want   string // "" passes
	}{
		{"no budget", 0, ""},
		{"the volumes exactly", 128, ""},
		{"room to spare", 512, ""},
		{"a budget below the volumes", 100, "sum to 128 MiB, over SANDBOX_DISK_MB's 100"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, _, _ := testProvider(t)
			p.cfg.DiskMB = c.diskMB
			err := p.Preflight(context.Background())
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// Once the smoke test has proved a template, a changed one fails Preflight and its runs
// are refused before any claim, until a restart proves it; the same template again is
// accepted.
func TestOnlyTheProvenTemplateRuns(t *testing.T) {
	p, api, sd := testProvider(t)
	ctx := context.Background()
	if err := p.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.proven = p.templateSum // what SmokeTest records once it passes
	p.mu.Unlock()
	if err := p.Preflight(ctx); err != nil {
		t.Fatalf("the proven template: %v", err)
	}
	api.tmplHook = func(s *podSpec) {
		s.Volumes[0]["emptyDir"] = json.RawMessage(`{"medium":"Memory","sizeLimit":"64Mi"}`)
	}
	if err := p.Preflight(ctx); err == nil || !strings.Contains(err.Error(), "changed after the startup smoke test") {
		t.Fatalf("a changed template: %v", err)
	}
	_, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1"})
	if err == nil || refusal(err) != sandbox.RefusalEnvironment || len(api.claims) != 0 || len(sd.starts) != 0 {
		t.Fatalf("a run on a changed template: %v, %d claims, %d starts", err, len(api.claims), len(sd.starts))
	}
	api.tmplHook = nil
	if err := p.Preflight(ctx); err != nil {
		t.Fatalf("the proven template again: %v", err)
	}
}

// A stream that stays open after the exit event is cut off after the grace, and the
// output kept is reported cut on both streams, never as complete (review, 2026-10-23).
// sandboxd ends the stream right after the exit event, so a normal run is not affected.
func TestOutputCutOffAfterExitIsMarkedCut(t *testing.T) {
	p, _, sd := testProvider(t)
	sd.run = func([]string, []byte) (string, string, int32) { return "1\n", "", 0 }
	sd.holdAfterExit.Store(true)
	res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
	if err != nil || res.Stdout != "1\n" || !res.StdoutTruncated || !res.StderrTruncated {
		t.Fatalf("got %q, cut %v and %v, %v", res.Stdout, res.StdoutTruncated, res.StderrTruncated, err)
	}
	drained(t, p)
	sd.holdAfterExit.Store(false)
	if res, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil || res.StdoutTruncated || res.StderrTruncated {
		t.Fatalf("a stream that ended after its exit event: cut %v and %v, %v", res.StdoutTruncated, res.StderrTruncated, err)
	}
	drained(t, p)
}

// keyRaw replaces the key volume's CSI source in a pod.
func keyRaw(p *pod, src string) { p.Spec.Volumes[1]["csi"] = json.RawMessage(src) }

// keyAttrs replaces the key volume's attributes in a pod with keyAttributes as edit leaves
// them.
func keyAttrs(p *pod, edit func(map[string]string)) {
	attrs := keyAttributes()
	edit(attrs)
	p.Spec.Volumes[1]["csi"] = keySource(attrs)
}

// scratchAt mounts a writable memory volume at path.
func scratchAt(p *pod, at string) {
	p.Spec.Volumes = append(p.Spec.Volumes, volume{"name": json.RawMessage(`"scratch"`), "emptyDir": json.RawMessage(`{"medium":"Memory","sizeLimit":"1Mi"}`)})
	p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, volumeMount{Name: "scratch", MountPath: at})
}
