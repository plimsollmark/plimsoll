package openshell

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"

	"github.com/plimsollmark/plimsoll/gen/go/openshell/openshellv1"
	"github.com/plimsollmark/plimsoll/gen/go/openshell/openshellv1/openshellv1connect"
	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/rpc"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/silentline"
)

func gatewayDown() (*openshellv1.GetGatewayInfoResponse, error) {
	return nil, connect.NewError(connect.CodeUnavailable, errors.New("one lost answer"))
}

// answerInfo sets how the gateway answers a driver check.
func (f *fakeGateway) answerInfo(info func() (*openshellv1.GetGatewayInfoResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.info = info
}

// floorRun sends a snippet that states a minimum isolation through the daemon's service.
func floorRun(ctx context.Context, svc *rpc.SandboxService) error {
	_, err := svc.Run(ctx, connect.NewRequest(&plimsollv1.RunRequest{Protocol: protocol.Number, MinimumIsolation: "container",
		Payload: &plimsollv1.RunRequest_Javascript{Javascript: &plimsollv1.JavaScriptRun{Code: "1"}}}))
	return err
}

// wireReason is the not-dispatched reason a service error carries on the wire.
func wireReason(err error) plimsollv1.NotDispatchedReason {
	var ce *connect.Error
	if errors.As(err, &ce) {
		for _, d := range ce.Details() {
			if v, derr := d.Value(); derr == nil {
				if nd, ok := v.(*plimsollv1.NotDispatched); ok {
					return nd.GetReason()
				}
			}
		}
	}
	return plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_UNSPECIFIED
}

// The gateway loses a run's check and is well again: that run is refused with nothing
// created, and the next caller that states a minimum isolation is let in at once, with the
// tier as it was, though a check that passed just before still stood in both caches. While
// the gateway stays gone, callers are told that the isolation is not known, not that it is
// weak, and share one check.
func TestTheNextCallerAsksAfterALostAnswer(t *testing.T) {
	t.Parallel()
	f, p := newFake(t)
	p.pf.TTL = preflightTTL
	f.run = echoScript
	ctx := context.Background()
	svc := rpc.NewSandboxService(p)
	if err := svc.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	f.answerInfo(gatewayDown)
	if err := floorRun(ctx, svc); wireReason(err) != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_ENVIRONMENT || p.IsolationClass() != sandbox.IsolationUnknown {
		t.Fatalf("a run whose check was lost: %v, tier %v", err, p.IsolationClass())
	}
	if n := f.called("CreateSandbox"); n != 0 {
		t.Errorf("%d sandboxes created without a passed check", n)
	}
	f.answerInfo(dockerInfo)
	if err := floorRun(ctx, svc); err != nil || p.IsolationClass() != sandbox.IsolationContainer {
		t.Fatalf("the next caller: %v, tier %v", err, p.IsolationClass())
	}

	f.answerInfo(gatewayDown)
	if err := floorRun(ctx, svc); err == nil {
		t.Fatal("a run whose check was lost was served")
	}
	asked, created := f.called("GetGatewayInfo"), f.called("CreateSandbox")
	for range 5 {
		err := floorRun(ctx, svc)
		if wireReason(err) != plimsollv1.NotDispatchedReason_NOT_DISPATCHED_REASON_ISOLATION || !strings.Contains(err.Error(), "not known right now") || strings.Contains(err.Error(), "below") {
			t.Errorf("a caller that meets the unknown tier is told %v", err)
		}
	}
	if n := f.called("GetGatewayInfo") - asked; n != 1 || f.called("CreateSandbox") != created {
		t.Errorf("five callers made %d checks and %d sandboxes, want 1 and none", n, f.called("CreateSandbox")-created)
	}
}

type callerKey struct{}

// judge stands between the provider and the fake gateway: it counts each caller's passed
// checks and holds every create and exec to one of the same caller's own. A check nobody's
// request made (the daemon's shared one) is caller 0's.
type judge struct {
	openshellv1connect.OpenShellClient
	fault func() (*openshellv1.GetGatewayInfoResponse, error) // answers a check instead; nil, nil asks the fake

	mu       sync.Mutex
	passed   map[int]int
	starts   int
	early    int // callers' checks before the shared one had passed
	breaches []string
}

func (j *judge) GetGatewayInfo(ctx context.Context, r *connect.Request[openshellv1.GetGatewayInfoRequest]) (*connect.Response[openshellv1.GetGatewayInfoResponse], error) {
	id, _ := ctx.Value(callerKey{}).(int)
	j.mu.Lock()
	if id != 0 && j.passed[0] == 0 {
		j.early++
	}
	j.mu.Unlock()
	if j.fault != nil {
		if info, err := j.fault(); info != nil || err != nil {
			return connect.NewResponse(info), err
		}
	}
	resp, err := j.OpenShellClient.GetGatewayInfo(ctx, r)
	if err == nil {
		j.mu.Lock()
		j.passed[id]++
		j.mu.Unlock()
	}
	return resp, err
}

func (j *judge) hold(ctx context.Context, what string) {
	id, _ := ctx.Value(callerKey{}).(int)
	if id == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.starts++
	if j.passed[id] == 0 {
		j.breaches = append(j.breaches, fmt.Sprintf("%s for caller %d with no passed check of its own", what, id))
	}
}

func (j *judge) CreateSandbox(ctx context.Context, r *connect.Request[openshellv1.CreateSandboxRequest]) (*connect.Response[openshellv1.SandboxResponse], error) {
	j.hold(ctx, "create")
	return j.OpenShellClient.CreateSandbox(ctx, r)
}

func (j *judge) ExecSandboxInteractive(ctx context.Context) *connect.BidiStreamForClient[openshellv1.ExecSandboxInput, openshellv1.ExecSandboxEvent] {
	j.hold(ctx, "exec")
	return j.OpenShellClient.ExecSandboxInteractive(ctx)
}

// Sixteen callers at once, as many as may wait, meet an unknown tier as the gateway comes
// back: one check lets them all in, and each run still starts behind a passed check of its own.
func TestManyCallersShareTheDoorAndNotTheCheck(t *testing.T) {
	t.Parallel()
	f, p := newFake(t)
	p.pf.TTL = preflightTTL
	f.run = echoScript
	j := &judge{OpenShellClient: p.client, passed: map[int]int{}}
	p.client = j
	f.answerInfo(func() (*openshellv1.GetGatewayInfoResponse, error) {
		// fixed-wait: the fake gateway's own answer time, so every caller arrives during the shared check
		time.Sleep(100 * time.Millisecond)
		return dockerInfo()
	})
	svc := rpc.NewSandboxService(p)
	var wg sync.WaitGroup
	for id := range 16 {
		wg.Go(func() {
			if err := floorRun(context.WithValue(context.Background(), callerKey{}, id+1), svc); err != nil {
				t.Errorf("caller %d: %v", id+1, err)
			}
		})
	}
	wg.Wait()
	if j.passed[0] != 1 || j.early != 0 || j.starts < 32 || len(j.breaches) > 0 {
		t.Errorf("%d shared checks, %d callers' checks before one passed, %d creates and execs; breaches %v", j.passed[0], j.early, j.starts, j.breaches)
	}
}

// Runs, session calls and polls at once, some hanging up early, against a gateway that
// loses 4 answers in 10 and names another driver in 2 of 10: no run starts without a passed
// check of its own, and every answer states the checked tier.
func TestNoRunStartsWithoutItsOwnCheck(t *testing.T) {
	t.Parallel()
	f, p := newFake(t)
	sc := &sessionScript{}
	f.run = sc.run
	s, err := p.OpenSession(context.Background(), sandbox.SessionOptions{Lifetime: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(context.Background())
	j := &judge{OpenShellClient: p.client, passed: map[int]int{}, fault: func() (*openshellv1.GetGatewayInfoResponse, error) {
		// fixed-wait: a gateway's uneven answer time, so checks overlap
		time.Sleep(time.Duration(rand.IntN(4)) * time.Millisecond)
		switch n := rand.IntN(10); {
		case n < 4:
			return gatewayDown()
		case n < 6:
			info, _ := dockerInfo()
			info.ComputeDrivers[0].Name = "podman"
			return info, nil
		}
		return nil, nil
	}}
	p.client = j
	var served atomic.Int64
	id := 0
	for range 6 {
		var wg sync.WaitGroup
		for i := range 60 {
			id++
			ctx := context.WithValue(context.Background(), callerKey{}, id)
			wg.Go(func() {
				if i%7 == 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, time.Duration(rand.IntN(5))*time.Millisecond)
					defer cancel()
				}
				run := p.RunJavaScript
				switch i % 10 {
				case 9:
					_ = p.Preflight(ctx)
					return
				case 8:
					run = s.RunJavaScript
				}
				if r, err := run(ctx, sandbox.Request{Code: "1", MinimumIsolation: sandbox.IsolationContainer}); err == nil {
					served.Add(1)
					if r.Isolation != sandbox.IsolationContainer {
						t.Errorf("a run served at %v", r.Isolation)
					}
				}
			})
		}
		wg.Wait()
	}
	if len(j.breaches) > 0 || served.Load() == 0 || j.starts == 0 {
		t.Errorf("%d served, %d creates and execs; breaches %v", served.Load(), j.starts, j.breaches)
	}
}

// silentClient takes every driver check and answers none.
type silentClient struct {
	openshellv1connect.OpenShellClient
}

func (silentClient) GetGatewayInfo(ctx context.Context, _ *connect.Request[openshellv1.GetGatewayInfoRequest]) (*connect.Response[openshellv1.GetGatewayInfoResponse], error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Against a silent gateway a run holds its place for one check's budget, whether or not its
// caller is still there.
func TestASilentGatewayHoldsARunForOneCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, err := newProvider(Config{GatewayURL: "https://gateway.test", CAFile: "ca.pem", CertFile: "cert.pem", KeyFile: "key.pem", Image: "plimsoll/sandbox:test"}, silentClient{})
		if err != nil {
			t.Fatal(err)
		}
		for _, leaves := range []time.Duration{100 * time.Millisecond, time.Hour} {
			ctx, cancel := context.WithTimeout(context.Background(), leaves)
			start := time.Now()
			_, err := p.RunJavaScript(ctx, sandbox.Request{Code: "1"})
			cancel()
			if _, marked := sandbox.NotDispatchedReason(err); !marked || time.Since(start) != driverCheckBudget {
				t.Errorf("a caller that leaves after %v: %v after %v; want a marked refusal after %v", leaves, err, time.Since(start), driverCheckBudget)
			}
		}
	})
}

// A check that began first and gets no answer ends after a newer one has passed: it fails,
// and the newer one's tier stands.
func TestAnOlderFailedCheckLeavesANewerPass(t *testing.T) {
	t.Parallel()
	f, p := newFake(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	f.answerInfo(func() (*openshellv1.GetGatewayInfoResponse, error) {
		select {
		case arrived <- struct{}{}:
			<-release
			return gatewayDown()
		default:
			return dockerInfo()
		}
	})
	older := make(chan error, 1)
	go func() { _, _, err := p.checkDriver(context.Background()); older <- err }()
	<-arrived
	if tier, _, err := p.checkDriver(context.Background()); err != nil || tier != sandbox.IsolationContainer {
		t.Fatalf("the newer check: %v, %v", tier, err)
	}
	close(release)
	if err := <-older; err == nil {
		t.Fatal("the older check passed on lost answers")
	}
	if got := p.IsolationClass(); got != sandbox.IsolationContainer {
		t.Errorf("the older check's failure left the tier %v; want the newer check's", got)
	}
}

// A run's own check passed; another caller's gets no answer while the run's sandbox is made.
// The run goes on with the version its own check read and asks nothing again.
func TestAnotherCallersLostCheckTakesNothingFromARun(t *testing.T) {
	t.Parallel()
	f, p := newFake(t)
	f.run = echoScript
	var asked atomic.Int64
	f.answerInfo(func() (*openshellv1.GetGatewayInfoResponse, error) {
		if asked.Add(1) == 1 {
			return dockerInfo()
		}
		return gatewayDown()
	})
	f.duringCreate = func() {
		if _, _, err := p.checkDriver(context.Background()); err == nil {
			t.Error("the other caller's check passed on a lost answer")
		}
	}
	if _, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"}); err != nil {
		t.Errorf("the run: %v", err)
	}
	if n := asked.Load(); n != 2 {
		t.Errorf("the gateway was asked %d times, want 2: once by the run, once by the other caller", n)
	}
}

// makes are the three ways a sandbox is made for a caller.
var makes = map[string]func(*Provider) error{
	"run": func(p *Provider) error {
		_, err := p.RunJavaScript(context.Background(), sandbox.Request{Code: "1"})
		return err
	},
	"open": func(p *Provider) error {
		s, err := p.OpenSession(context.Background(), sandbox.SessionOptions{Lifetime: time.Minute})
		if err == nil {
			err = s.Close(context.Background())
		}
		return err
	},
	"pool member": func(p *Provider) error {
		s, key, err := p.makePoolMember(context.Background(), nil, time.Now().Add(time.Minute))
		if err != nil {
			return err
		}
		p.discardPoolMember(s, func() {})
		if want := poolKey(sandbox.IsolationContainer, "0.1.2+fake"); key != want {
			return fmt.Errorf("kept under %q, want its own check's %q", key, want)
		}
		return nil
	},
}

// The gateway is replaced by a release nobody measured while a sandbox is made, and another
// caller's check has read that release: the sandbox is refused, though its own check read the
// one before.
func TestASandboxIsJudgedByTheNewestRelease(t *testing.T) {
	t.Parallel()
	for name, made := range makes {
		f, p, _ := bareProvider(t)
		f.duringCreate = func() {
			f.answerInfo(func() (*openshellv1.GetGatewayInfoResponse, error) {
				info, err := dockerInfo()
				info.GatewayVersion = "0.1.99"
				return info, err
			})
			if _, _, err := p.checkDriver(context.Background()); err != nil {
				t.Error(err)
			}
		}
		if err := made(p); err == nil || !strings.Contains(err.Error(), `"0.1.99"`) {
			t.Errorf("%s: %v; want it refused for the new release", name, err)
		}
	}
}

// overtaken makes the next check pass after a newer one was lost, so that only its caller
// knows what it read; the gateway answers no question after it.
func overtaken(f *fakeGateway, p *Provider) {
	var asked atomic.Int64
	f.answerInfo(func() (*openshellv1.GetGatewayInfoResponse, error) {
		if asked.Add(1) > 1 {
			return gatewayDown()
		}
		_, _, _ = p.checkDriver(context.Background())
		return dockerInfo()
	})
}

// A run, an open, a pool member and a claim each go on with what their own check read when a
// newer check was lost.
func TestEachCarriesWhatItsOwnCheckRead(t *testing.T) {
	t.Parallel()
	for name, made := range makes {
		f, p, _ := bareProvider(t)
		overtaken(f, p)
		if err := made(p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	f, p, _ := bareProvider(t)
	member := startBarePool(t, p, 1).Members()[0]
	overtaken(f, p)
	s, err := p.OpenSession(context.Background(), sandbox.SessionOptions{Lifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(context.Background()) }()
	if got := s.(*session).b.name; got != member {
		t.Errorf("the open made %s; want the waiting member %s", got, member)
	}
}

// The connection to the gateway goes silent: the client's health check drops it and the
// next check goes out on a new one.
func TestASilentLineToTheGatewayIsReplaced(t *testing.T) {
	t.Parallel()
	f, _ := newFake(t)
	synctest.Test(t, func(t *testing.T) {
		_, handler := openshellv1connect.NewOpenShellHandler(f)
		srv, line := silentline.Serve(t, handler)
		cfg := Config{GatewayURL: srv.URL, Image: "plimsoll/sandbox:test"}
		cfg.CAFile, cfg.CertFile, cfg.KeyFile = clientFiles(t, srv)
		hc, err := cfg.httpClient()
		if err != nil {
			t.Fatal(err)
		}
		hc.Transport.(*http.Transport).DialContext = line.Dial
		defer hc.CloseIdleConnections()
		p, err := newProvider(cfg, openshellv1connect.NewOpenShellClient(hc, cfg.GatewayURL, connect.WithGRPC()))
		if err != nil {
			t.Fatal(err)
		}
		line.Replaced(t, func() error {
			_, _, err := p.checkDriver(context.Background())
			return err
		})
	})
}

// clientFiles writes the CA srv's certificate is its own of, and a client pair.
func clientFiles(t *testing.T, srv *httptest.Server) (ca, cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return write("ca.pem", "CERTIFICATE", srv.Certificate().Raw), write("cert.pem", "CERTIFICATE", der), write("key.pem", "EC PRIVATE KEY", kd)
}
