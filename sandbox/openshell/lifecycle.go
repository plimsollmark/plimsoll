package openshell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/plimsollmark/plimsoll/gen/go/openshell/datamodelv1"
	"github.com/plimsollmark/plimsoll/gen/go/openshell/openshellv1"
	"github.com/plimsollmark/plimsoll/gen/go/openshell/sandboxv1"
	"github.com/plimsollmark/plimsoll/sandbox"
	"github.com/plimsollmark/plimsoll/sandbox/internal/deadline"
	"github.com/plimsollmark/plimsoll/sandbox/internal/providerkit"
)

const (
	// workspace is the OpenShell workspace every request names; the gateway requires
	// a named workspace on every call.
	workspace = "default"
	// instanceLabel carries the provider instance on every sandbox it creates.
	instanceLabel = "plimsoll.instance"
	// runLabel marks every sandbox plimsoll creates for a run, whatever the instance,
	// so ReconcileOrphans can find what another instance left behind.
	runLabel = "plimsoll.run"
	// lifetimeLabel declares, in whole seconds from creation, how long the creator may
	// use the sandbox: the run's deadline. OpenShell sandboxes never expire, so one
	// whose creator crashed would live until someone deleted it by hand; any instance
	// may reap a sandbox that has outlived its declaration.
	lifetimeLabel = "plimsoll.lifetime"
	// staleMargin is added to a declared lifetime before another instance's sandbox
	// counts as abandoned (Provider.staleAfter; the live suite shortens it). It is above
	// deleteBudget, the time the creator's own delete may still be retrying; a larger
	// margin costs only that an orphan lives that much longer. Clock skew is not
	// assumed small: each create measures it (clockSkew) and ages are read with it.
	staleMargin = 5 * time.Minute
	// defaultLifetime is declared when the creating context has no deadline (a run
	// always has one): the longest project budget plus the runner's grace.
	defaultLifetime = projectMax + runnerGrace
	// namePrefix starts every sandbox name. A name is at most 19 characters (the
	// gateway refuses longer ones), so the prefix leaves room for 14 hex digits.
	namePrefix = "plp-"
	// readyPoll is how often create reads a new sandbox's phase; ready arrives about
	// 0.55 s after create on the docker driver with a local image.
	readyPoll = 50 * time.Millisecond
	// stdinFrame is the size of one stdin message. The gateway decodes at most 1 MiB
	// per message; the stream as a whole has no cap (measured to 64 MiB).
	stdinFrame = 64 << 10
	// relayBackstop is added to the remaining run budget for the exec's
	// execution_timeout. It never kills anything (the gateway only stops relaying);
	// it ends the gateway's side of a relay whose cancellation never arrived.
	relayBackstop = 10 * time.Second
	// deleteBudget bounds one background delete, retries included. The delete call
	// alone takes about 5 s for a sandbox older than a second.
	deleteBudget = 60 * time.Second
	// postExitGrace bounds how long exec keeps reading after the exit event. A v0.1.2
	// gateway ends the stream right after it (measured 2026-09-29: an exec of
	// `echo hi` took 6 to 8 ms with this read in place), so it is paid only by a
	// gateway that leaves the stream open; a second covers frames already in flight
	// without visibly slowing each exec there.
	postExitGrace = time.Second
	// maxListPages bounds ReconcileOrphans' walk over ListSandboxes pages.
	maxListPages = 50
	// agentProposalsSetting is the effective setting that lets code inside a sandbox
	// propose policy changes, which a gateway in auto approval mode can apply while
	// the sandbox runs. The read-back policy is evidence only while it is off.
	agentProposalsSetting = "agent_policy_proposals_enabled"
)

func ws() *datamodelv1.WorkspaceSelector {
	return &datamodelv1.WorkspaceSelector{Selection: &datamodelv1.WorkspaceSelector_Workspace{Workspace: workspace}}
}

// ---- isolation evidence ----

// checkDriver reads the gateway's compute driver and records the tier it implies:
// container for docker, and a refusal for anything else, including a gateway that
// will not say. It returns that tier and the version the same answer states, which a run
// goes on with whatever another caller's check finds meanwhile. IsolationClass reports the result until a newer check's. It runs detached
// from ctx, under driverCheckBudget: a caller whose request ended during it (a 1 ms
// timeout) would otherwise set the tier to unknown for every caller that states a floor.
func (p *Provider) checkDriver(ctx context.Context) (sandbox.IsolationClass, string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), driverCheckBudget)
	defer cancel()
	n := p.order.Begin()
	tier, version, err := p.readDriver(ctx)
	if err != nil {
		tier = sandbox.IsolationUnknown
	}
	p.mu.Lock()
	if !p.order.Newest(n) {
		p.mu.Unlock()
		return tier, version, err
	}
	lost := p.tier != sandbox.IsolationUnknown && tier == sandbox.IsolationUnknown
	regained := p.tierLost && tier != sandbox.IsolationUnknown
	if lost {
		p.tierLost = true
		p.pf.Forget()
	}
	if regained {
		p.tierLost = false
	}
	p.tier, p.version = tier, version
	p.mu.Unlock()
	// A daemon refuses every request that states a minimum isolation while the tier
	// is unknown, before the provider is asked, so the change is worth a line each way.
	if lost {
		slog.Warn("openshell: the driver check failed, so the isolation tier is unknown; requests that state a minimum isolation are refused until a check passes, which such a request asks for", "error", err)
	}
	if regained {
		slog.Info("openshell: the driver check passed again; the isolation tier is restored", "tier", tier.String(), "gateway_version", version)
	}
	return tier, version, err
}

// gatewayVersion is the version the last driver check reported.
func (p *Provider) gatewayVersion() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.version
}

func (p *Provider) readDriver(ctx context.Context) (sandbox.IsolationClass, string, error) {
	resp, err := p.client.GetGatewayInfo(ctx, connect.NewRequest(&openshellv1.GetGatewayInfoRequest{}))
	if err != nil {
		if code := connect.CodeOf(err); code == connect.CodePermissionDenied || code == connect.CodeUnauthenticated {
			return sandbox.IsolationUnknown, "", fmt.Errorf("openshell: the gateway refused GetGatewayInfo (%v), so this identity cannot learn the compute driver and the isolation tier is unknown; refusing to serve (under OIDC the call needs the platform_admin role): %w", code, err)
		}
		return sandbox.IsolationUnknown, "", fmt.Errorf("openshell gateway info: %w", err)
	}
	version := resp.Msg.GetGatewayVersion()
	drivers := resp.Msg.GetComputeDrivers()
	if len(drivers) != 1 {
		return sandbox.IsolationUnknown, version, fmt.Errorf("openshell: the gateway reports %d compute drivers, want exactly one", len(drivers))
	}
	// Without a runtime class the driver must be docker, the container tier; with one it
	// must be kubernetes, the only driver that turns the class into the pod's, and the
	// tier is the class's (validate admits only a vm-tier class). Any other driver, or a
	// class on docker (which has none), is refused.
	want, tier := "docker", sandbox.IsolationContainer
	if p.cfg.RuntimeClass != "" {
		want, tier = "kubernetes", sandbox.IsolationVM
	}
	d := drivers[0]
	if d.GetName() != want || d.GetCapabilities().GetDriverName() != want {
		return sandbox.IsolationUnknown, version, fmt.Errorf("openshell: the gateway runs compute driver %q (reported as %q), and %s; it is refused", d.GetName(), d.GetCapabilities().GetDriverName(), driverRule(p.cfg.RuntimeClass))
	}
	rc := d.GetCapabilities().GetResourceCapabilities()
	if !rc.GetMemory().GetLimitSupported() || !rc.GetCpu().GetLimitSupported() {
		return sandbox.IsolationUnknown, version, fmt.Errorf("openshell: the gateway's %s driver does not report per-sandbox memory and CPU limit support, which every run requests", want)
	}
	return tier, version, nil
}

// driverRule says which driver a configuration requires, for the refusal of another.
func driverRule(class string) string {
	if class == "" {
		return "without SANDBOX_OPENSHELL_RUNTIME_CLASS only the docker driver has been tested with plimsoll"
	}
	return fmt.Sprintf("runtime class %s needs the kubernetes driver, the one that sets a sandbox pod's runtime class", class)
}

// ---- lifecycle: create, exec, delete ----

// box is a live sandbox: the name this provider chose and the id the gateway gave it.
type box struct {
	name string
	id   string
	// inside is what proveInside read in it before any code, at the vm tier (zero below it).
	inside insideReport
}

// create starts a sandbox with the run policy and resources, waits until it is ready,
// and refuses it unless the gateway reads back exactly what was requested. The name is
// tracked before the request is sent, so ReconcileOrphans never races a create, and
// any failure after that deletes the sandbox (off the caller's path), since the
// gateway may have created it even when its answer never arrived.
//
// The split into create, exec and delete is deliberate: a session (session.go) is the
// same create and exec without the per-run delete.
func (p *Provider) create(ctx context.Context) (box, error) {
	lifetime := defaultLifetime
	if dl, ok := ctx.Deadline(); ok {
		lifetime = time.Until(dl)
	}
	return p.createFor(ctx, "", lifetime)
}

// createFor is create declaring lifetime: a run's start allowance and its own budget, since
// the run's clock starts only when the sandbox is ready (providerkit.StartAllowance). version
// is the gateway's, from the caller's own check, or "" (releaseForPolicy).
func (p *Provider) createFor(ctx context.Context, version string, lifetime time.Duration) (box, error) {
	b, _, err := p.createBox(ctx, version, lifetime, nil, nil, p.runDisk)
	return b, err
}

// createBox is create with the lifetime to declare, the main process (nil leaves the
// gateway's default, a login shell), extra labels and the driver config (the sized
// /tmp; nil sends none). At the vm tier it has the start allowance and no longer, whatever
// its caller's deadline: the check from inside tells a sandbox's own kernel from its node's
// by uptime, which holds only while no node can have booted since the create (checkOwnBoot).
//
// Every sandbox comes from here, and only from an operation counted before Drain
// began, which tracks the name before its count ends: Drain waits for the count, then
// for every tracked name, so no create this process sends starts after Drain returns.
// Not proven: that the gateway never completes a create whose request was cancelled
// after the delete for its name found nothing and the name was untracked. Such a
// sandbox would outlive Drain until another instance's ReconcileOrphans reaps it.
func (p *Provider) createBox(ctx context.Context, version string, lifetime time.Duration, command []string, extra map[string]string, disk *structpb.Struct) (_ box, _ map[string]string, err error) {
	if p.cfg.RuntimeClass != "" {
		caller := ctx
		startCtx, cancel := context.WithTimeout(ctx, p.startAllowance)
		defer cancel()
		ctx = startCtx
		// A create the allowance ended ran nothing and is the provider's to state; one its
		// caller's own context ended (a run's start is one such caller) is the caller's.
		defer func() {
			if deadline.Expired(caller) == nil {
				err = sandbox.RefuseStart(caller, startCtx, Name, p.startAllowance, err)
			}
		}()
	}
	leave, entered := p.sessions.Enter()
	if !entered {
		return box{}, nil, sandbox.AtCapacity(sandbox.CapacityProvider, errDraining)
	}
	b := box{name: namePrefix + providerkit.RandHex(7)}
	labels := map[string]string{
		instanceLabel: p.instance,
		runLabel:      "1",
		lifetimeLabel: strconv.FormatInt(max(1, int64((lifetime+time.Second-1)/time.Second)), 10),
	}
	for k, v := range extra {
		labels[k] = v
	}
	p.leases.Track(b.name)
	leave()
	ok := false
	defer func() {
		if !ok {
			p.deleteLater(ctx, b)
		}
	}()
	issued := time.Now()
	_, err = p.client.CreateSandbox(ctx, connect.NewRequest(&openshellv1.CreateSandboxRequest{
		WorkspaceScope: ws(),
		Name:           b.name,
		Labels:         labels,
		Spec: &openshellv1.SandboxSpec{
			Template: &openshellv1.SandboxTemplate{Image: p.cfg.Image, RuntimeClassName: p.cfg.RuntimeClass, Resources: p.resources, DriverConfig: disk},
			Policy:   p.policy,
			Command:  command,
		},
	}))
	if err != nil {
		if disk != nil && strings.Contains(err.Error(), "allow_driver_config") {
			return box{}, nil, fmt.Errorf("openshell create sandbox: %w (SANDBOX_DISK_MB sizes /tmp through the sandbox's driver config, which this gateway accepts only with allow_driver_config = true)", err)
		}
		return box{}, nil, fmt.Errorf("openshell create sandbox: %w", err)
	}
	sb, err := p.waitReady(ctx, b.name)
	if err != nil {
		return box{}, nil, err
	}
	if skew, ok := clockSkew(issued, time.Now(), sb.GetMetadata().GetCreatedTime()); ok {
		p.noteSkew(skew)
	}
	b.id = sb.GetMetadata().GetId()
	if err := p.verifySandbox(sb, labels, command, disk); err != nil {
		return box{}, nil, err
	}
	if err := p.verifyConfig(ctx, b.name, version); err != nil {
		return box{}, nil, err
	}
	// At the vm tier, the sandbox is held to a VM of its own from inside before anything
	// else is sent to it: a run's code, a session's first call, the smoke test's probes.
	if b.inside, err = p.proveInside(ctx, b, issued); err != nil {
		return box{}, nil, err
	}
	ok = true
	return b, labels, nil
}

func (p *Provider) waitReady(ctx context.Context, name string) (*openshellv1.Sandbox, error) {
	for {
		resp, err := p.client.GetSandbox(ctx, connect.NewRequest(&openshellv1.GetSandboxRequest{WorkspaceScope: ws(), Name: name}))
		if err != nil {
			return nil, fmt.Errorf("openshell get sandbox: %w", err)
		}
		sb := resp.Msg.GetSandbox()
		switch phase := sb.GetStatus().GetPhase(); phase {
		case openshellv1.SandboxPhase_SANDBOX_PHASE_READY:
			return sb, nil
		case openshellv1.SandboxPhase_SANDBOX_PHASE_UNSPECIFIED,
			openshellv1.SandboxPhase_SANDBOX_PHASE_PROVISIONING,
			openshellv1.SandboxPhase_SANDBOX_PHASE_STARTING,
			openshellv1.SandboxPhase_SANDBOX_PHASE_UNKNOWN:
		default:
			return nil, fmt.Errorf("openshell create sandbox: sandbox reached phase %v instead of ready: %s", phase, conditionSummary(sb))
		}
		if err := providerkit.Sleep(ctx, readyPoll); err != nil {
			return nil, err
		}
	}
}

// conditionSummary is a bounded description of a sandbox's conditions for an error.
func conditionSummary(sb *openshellv1.Sandbox) string {
	s := ""
	for _, c := range sb.GetStatus().GetConditions() {
		s += fmt.Sprintf("[%s=%s %s: %s]", c.GetType(), c.GetStatus(), c.GetReason(), c.GetMessage())
		if len(s) > 512 {
			return s[:512] + "..."
		}
	}
	return s
}

// verifySandbox checks the sandbox record against the request: every label sent, the
// configured image, the requested limits, the driver config as sent (none when disk is
// nil), the policy as sent, no credential providers attached, no workload template, none
// of the fields plimsoll never sets (unsetFields), and, when command is not nil, the main
// process. readBackFields decides every field of the record.
func (p *Provider) verifySandbox(sb *openshellv1.Sandbox, labels map[string]string, command []string, disk *structpb.Struct) error {
	meta, spec := sb.GetMetadata(), sb.GetSpec()
	for key, want := range labels {
		if got := meta.GetLabels()[key]; got != want {
			return fmt.Errorf("openshell verify sandbox: label %s reads back %q, requested %q", key, got, want)
		}
	}
	switch {
	case meta.GetId() == "":
		return errors.New("openshell verify sandbox: the ready sandbox has no id")
	case spec.GetTemplate().GetImage() != p.cfg.Image:
		return fmt.Errorf("openshell verify sandbox: image reads back %q, requested %q", spec.GetTemplate().GetImage(), p.cfg.Image)
	case spec.GetTemplate().GetRuntimeClassName() != p.cfg.RuntimeClass:
		// The class names the boundary the tier states: none on docker, the configured
		// Kata class on kubernetes. A gateway default (default_runtime_class_name) or a
		// driver config that replaced it reads back here.
		return fmt.Errorf("openshell verify sandbox: runtime class reads back %q, requested %q", truncate([]byte(spec.GetTemplate().GetRuntimeClassName()), 64), p.cfg.RuntimeClass)
	case !proto.Equal(spec.GetTemplate().GetResources(), p.resources):
		return fmt.Errorf("openshell verify sandbox: resources read back as %v, requested %v", spec.GetTemplate().GetResources().AsMap(), p.resources.AsMap())
	case !sameStruct(spec.GetTemplate().GetDriverConfig(), disk):
		return fmt.Errorf("openshell verify sandbox: driver config read back as %v, requested %v", spec.GetTemplate().GetDriverConfig().AsMap(), disk.AsMap())
	case !proto.Equal(spec.GetPolicy(), p.policy):
		return errors.New("openshell verify sandbox: the sandbox spec's policy differs from the policy sent")
	case len(spec.GetProviders()) > 0:
		return fmt.Errorf("openshell verify sandbox: credential providers %v are attached; plimsoll attaches none", spec.GetProviders())
	case sb.GetCreatedFromWorkloadTemplate() != nil:
		return fmt.Errorf("openshell verify sandbox: the sandbox was made from workload template %q; plimsoll sends its spec inline", sb.GetCreatedFromWorkloadTemplate().GetName())
	case unsetFields(spec) != "":
		// Fields plimsoll never sets must read back empty: an agent socket, injected
		// environment, user namespaces, or platform labels or
		// annotations would each change the sandbox from the one asked for.
		return fmt.Errorf("openshell verify sandbox: %s reads back set; plimsoll sets none", unsetFields(spec))
	case command != nil && !slices.Equal(spec.GetCommand(), command):
		return fmt.Errorf("openshell verify sandbox: the main process reads back as %q, requested %q", spec.GetCommand(), command)
	case unknownField(spec.ProtoReflect()) != "":
		return fmt.Errorf("openshell verify sandbox: the sandbox spec carries %s, which this plimsoll's copy of the OpenShell API (v0.1.10) does not define, so it cannot compare it; a newer gateway's setting is refused until plimsoll knows it", unknownField(spec.ProtoReflect()))
	}
	return nil
}

// unknownField names the first field under m that the generated code does not define
// ("openshell.v1.SandboxSpec field 15"), or "". A read-back compares what it can decode;
// a field from a newer gateway's API reaches it only as undecoded bytes, a setting it
// can neither compare nor rule out, so the read-back refuses it instead of passing it
// over.
func unknownField(m protoreflect.Message) string {
	if raw := m.GetUnknown(); len(raw) > 0 {
		num, _, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return fmt.Sprintf("an undecodable field of %s", m.Descriptor().FullName())
		}
		return fmt.Sprintf("%s field %d", m.Descriptor().FullName(), num)
	}
	found := ""
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			if fd.MapValue().Message() != nil {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					found = unknownField(mv.Message())
					return found == ""
				})
			}
		case fd.IsList():
			if fd.Message() != nil {
				for i := 0; i < v.List().Len() && found == ""; i++ {
					found = unknownField(v.List().Get(i).Message())
				}
			}
		case fd.Message() != nil:
			found = unknownField(v.Message())
		}
		return found == ""
	})
	return found
}

// unsetFields names the first field of spec that plimsoll never sets but that reads
// back set, or "".
func unsetFields(spec *openshellv1.SandboxSpec) string {
	t := spec.GetTemplate()
	switch {
	case t.GetAgentSocket() != "":
		return "template.agent_socket"
	case len(t.GetEnvironment()) > 0:
		return "template.environment"
	case len(spec.GetEnvironment()) > 0:
		return "environment"
	case t.UserNamespaces != nil:
		return "template.user_namespaces"
	case len(t.GetLabels()) > 0:
		return "template.labels"
	case len(t.GetAnnotations()) > 0:
		return "template.annotations"
	case spec.GetResourceRequirements().GetGpu() != nil:
		// Its presence is a GPU request: a host device in the sandbox.
		return "resource_requirements.gpu"
	case spec.GetRestartPolicy() != openshellv1.SandboxRestartPolicy_SANDBOX_RESTART_POLICY_UNSPECIFIED &&
		spec.GetRestartPolicy() != openshellv1.SandboxRestartPolicy_SANDBOX_RESTART_POLICY_NEVER:
		// Under any other policy the gateway replaces the runtime after the main process
		// exits, so a session whose main process ended would go on in a new one. v0.1.10
		// stores an unset policy as NEVER (read back 2026-11-25).
		return "restart_policy"
	}
	// Every other field's decision, and why, is its row in readBackFields.
	return ""
}

// verifyConfig reads the sandbox's effective configuration back and refuses the run
// on any difference from what was sent: the policy must come from the sandbox (a
// gateway-wide policy would replace it), hash to the value computed from the policy
// sent, equal it field for field, and be admitted; no application route or supervisor
// middleware service may be bound to the sandbox; the gateway's policy validation
// failure mode must be fail_closed; and the setting that lets code inside the sandbox
// propose policy changes must be off. readBackFields decides every field. version is as in
// createFor.
func (p *Provider) verifyConfig(ctx context.Context, name, version string) error {
	cfg, err := p.readConfig(ctx, name)
	if err != nil {
		return err
	}
	return p.checkConfig(cfg, func() (string, error) { return p.releaseForPolicy(ctx, version) })
}

// releaseForPolicy is the gateway version the no-value rule (proposalsOff) reads: the last
// check's, which knows of a gateway replaced since the caller's own; when that one was lost,
// own, the version the caller's own check read, so that another caller's lost check takes
// nothing from a run. With neither (the provider has run no driver check yet, or a session's
// call meets a lost one) it asks the gateway again rather than judge "no value" against an
// unknown release, which refuses even a measured one. Found live on 2026-10-24: a create
// before the first check was refused on a v0.1.2 gateway, and a check that failed once
// would have refused every create and ended every session's read-back as "changed".
func (p *Provider) releaseForPolicy(ctx context.Context, own string) (string, error) {
	if v := p.gatewayVersion(); v != "" {
		return v, nil
	}
	if own != "" {
		return own, nil
	}
	_, v, err := p.checkDriver(ctx)
	if v != "" {
		return v, nil // the version is known even when the driver check found a fault
	}
	if err == nil {
		err = errors.New("the gateway reports none")
	}
	return "", &versionUnknownError{err}
}

// versionUnknownError is a policy check that needed the gateway's version and could not
// learn it: the gateway did not answer, or reports none. It says nothing about whether
// the sandbox changed.
type versionUnknownError struct{ err error }

func (e *versionUnknownError) Error() string {
	return "openshell read policy back: the gateway's version is not known: " + e.err.Error()
}

func (e *versionUnknownError) Unwrap() error { return e.err }

// readConfig reads the sandbox's effective configuration. Its error says the gateway
// did not answer, not that the configuration differs.
func (p *Provider) readConfig(ctx context.Context, name string) (*sandboxv1.GetSandboxConfigResponse, error) {
	resp, err := p.client.GetSandboxConfig(ctx, connect.NewRequest(&sandboxv1.GetSandboxConfigRequest{WorkspaceScope: ws(), Name: name}))
	if err != nil {
		return nil, fmt.Errorf("openshell read policy back: %w", err)
	}
	return resp.Msg, nil
}

// checkConfig is verifyConfig's comparison, of a configuration readConfig read. release
// gives the gateway's version, asked for only when the no-value rule needs it: an
// explicit false needs no version (review, 2026-10-24).
func (p *Provider) checkConfig(cfg *sandboxv1.GetSandboxConfigResponse, release func() (string, error)) error {
	switch {
	case cfg.GetPolicySource() != sandboxv1.PolicySource_POLICY_SOURCE_SANDBOX:
		return fmt.Errorf("openshell read policy back: the effective policy comes from %v, not from the sandbox; a gateway-wide policy replaces the one plimsoll sent", cfg.GetPolicySource())
	case cfg.GetPolicyHash() != p.policyHash:
		return fmt.Errorf("openshell read policy back: hash %q, the policy sent hashes to %q", cfg.GetPolicyHash(), p.policyHash)
	case !proto.Equal(cfg.GetPolicy(), p.policy):
		return errors.New("openshell read policy back: the effective policy differs from the policy sent")
	case !cfg.GetConfigurationAdmitted():
		return fmt.Errorf("openshell read policy back: the configuration is not admitted: %q", cfg.GetConfigurationError())
	case len(cfg.GetServiceRoutes()) > 0:
		return fmt.Errorf("openshell read policy back: %d application route(s) into the sandbox are configured; plimsoll exposes none", len(cfg.GetServiceRoutes()))
	case len(cfg.GetSupervisorMiddlewareServices()) > 0:
		return fmt.Errorf("openshell read policy back: %d supervisor middleware service(s) are bound to the sandbox; plimsoll's policy names none", len(cfg.GetSupervisorMiddlewareServices()))
	case cfg.GetPolicyValidationFailureMode() != "" && cfg.GetPolicyValidationFailureMode() != "fail_closed":
		// Under retain_last_valid a supervisor that rejects a policy generation keeps
		// the one it loaded before, so the policy read back above would not be the one
		// enforced; under fail_closed it denies new egress instead (OpenShell v0.1.10,
		// apply_policy_validation_failure). A mode plimsoll does not know is refused too.
		return fmt.Errorf("openshell read policy back: the gateway's policy_validation_failure_mode is %q; only fail_closed keeps the policy read back the one the sandbox enforces", cfg.GetPolicyValidationFailureMode())
	case unknownField(cfg.ProtoReflect()) != "":
		return fmt.Errorf("openshell read policy back: the effective configuration carries %s, which this plimsoll's copy of the OpenShell API (v0.1.10) does not define, so it cannot compare it; a newer gateway's setting is refused until plimsoll knows it", unknownField(cfg.ProtoReflect()))
	}
	return proposalsOff(cfg.GetSettings(), release)
}

// omittedMeansOff are the gateway releases measured to report agentProposalsSetting with
// no value when nothing set it, and to default it to false: v0.1.2 (crates/openshell-core/
// src/settings.rs; measured 2026-09-29) v0.1.10 (the supervisor's
// agent_proposals_enabled_from_settings reads no value as false; measured 2026-11-25 by
// TestOpenShellProposalsOffByDefaultLive: no policy_advisor skill in the sandbox, and
// policy.local answers 404 feature_disabled) and v0.1.11 (the same test, 2026-12-07,
// through the launched docker driver). A release joins only by the same
// measurement; the releases between the two were never measured.
var omittedMeansOff = map[string]bool{"0.1.2": true, "0.1.10": true, "0.1.11": true}

// proposalsOff proves agentProposalsSetting off, failing closed: only an explicit
// boolean false, or the key reported with no value by a gateway release in
// omittedMeansOff. Any other release that reports no value is refused, since its
// default is not known: no value used to be accepted from every release, resting on
// v0.1.2's default unchecked (review, 2026-10-23). An operator sets the key to false
// gateway-wide to run on such a release. A missing key, true, or a value of another type
// cannot be proven off.
func proposalsOff(settings map[string]*sandboxv1.EffectiveSetting, release func() (string, error)) error {
	setting, reported := settings[agentProposalsSetting]
	if !reported {
		return fmt.Errorf("openshell read policy back: the gateway did not report %s, so it cannot be proven off", agentProposalsSetting)
	}
	if setting.GetValue() == nil {
		gatewayVersion, err := release()
		if err != nil {
			return err
		}
		if omittedMeansOff[gatewayRelease(gatewayVersion)] {
			return nil
		}
		return fmt.Errorf("openshell read policy back: gateway %q reports %s with no value, and no measurement shows that release defaults it to false; set it to false gateway-wide", gatewayVersion, agentProposalsSetting)
	}
	if b, ok := setting.GetValue().GetValue().(*sandboxv1.SettingValue_BoolValue); ok && !b.BoolValue {
		return nil
	}
	return fmt.Errorf("openshell read policy back: %s is on or not a boolean false, so code in the sandbox could propose policy changes after the read-back", agentProposalsSetting)
}

// gatewayRelease is the release a gateway version names: "v0.1.2" and "0.1.2+abc" (build
// metadata) are release "0.1.2", but a prerelease such as "0.1.2-rc.1" is its own, since
// its defaults were never measured (review, 2026-10-24).
func gatewayRelease(version string) string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	return v
}

// execOutput is one command's captured result. exited says the gateway delivered an
// exit status; without one, the output is whatever arrived before the stream ended.
type execOutput struct {
	stdout, stderr                   []byte
	stdoutTruncated, stderrTruncated bool
	exitCode                         int
	exited                           bool
	// lateOutput says output arrived after the exit event. It is kept, since for a
	// project run it could be the report; its arrival contradicts the ordering
	// measured on v0.1.2, so it is logged too.
	lateOutput bool
	// cutAfterExit says the stream after the exit event ended otherwise than by its own
	// end, so output may be missing; both streams are reported cut.
	cutAfterExit bool
}

// exec runs argv in the sandbox over ExecSandboxInteractive, always the streaming RPC:
// unary ExecSandbox caps stdin below 1 MiB, and cancelling it leaves the command
// running. stdin goes in stdinFrame messages, then the request side is half-closed,
// which the gateway turns into end of input. Each output stream keeps its first
// stdoutCap or stderrCap bytes and flags any it drops, the docker provider's
// semantics; the rest is read and discarded so the exit status still arrives.
//
// The exit status is authoritative: a command that exits without reading its stdin
// makes the send side fail while the exit event still arrives. ctx ending cancels the
// stream, which kills the command and its process group on the docker driver, so ctx's
// deadline is the run's kill switch. Measured on v0.1.2 (TestMeasureOpenShellCallBoundary):
// a descendant that detached with setsid survives the cancel, and after a normal exit
// nothing still running is killed; a per-run sandbox's delete ends both.
func (p *Provider) exec(ctx context.Context, b box, argv []string, env map[string]string, stdin []byte, stdoutCap, stderrCap int) (execOutput, error) {
	return p.execWatch(ctx, b, argv, env, stdin, stdoutCap, stderrCap, nil)
}

// execWatch is exec with watch, when not nil, given each stdout chunk as it arrives:
// how a caller learns that a long-running command (the grant relay) is ready while
// the command runs on.
func (p *Provider) execWatch(ctx context.Context, b box, argv []string, env map[string]string, stdin []byte, stdoutCap, stderrCap int, watch func([]byte)) (execOutput, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream := p.client.ExecSandboxInteractive(streamCtx)
	start := &openshellv1.ExecSandboxRequest{
		WorkspaceScope: ws(),
		Sandbox:        b.name,
		Command:        argv,
		Environment:    env,
		NoLoginShell:   true,
	}
	if deadline, ok := ctx.Deadline(); ok {
		start.ExecutionTimeout = durationpb.New(max(time.Until(deadline), 0) + relayBackstop)
	}
	sent := make(chan error, 1)
	go func() {
		err := stream.Send(&openshellv1.ExecSandboxInput{Payload: &openshellv1.ExecSandboxInput_Start{Start: start}})
		for off := 0; err == nil && off < len(stdin); off += stdinFrame {
			err = stream.Send(&openshellv1.ExecSandboxInput{Payload: &openshellv1.ExecSandboxInput_Stdin{Stdin: stdin[off:min(off+stdinFrame, len(stdin))]}})
		}
		if cerr := stream.CloseRequest(); err == nil {
			err = cerr
		}
		sent <- err
	}()

	stdout, stderr := providerkit.Capture{Limit: stdoutCap}, providerkit.Capture{Limit: stderrCap}
	var out execOutput
	var recvErr error
	for !out.exited {
		ev, err := stream.Receive()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				recvErr = err
			}
			break
		}
		switch pl := ev.GetPayload().(type) {
		case *openshellv1.ExecSandboxEvent_Stdout:
			stdout.Write(pl.Stdout.GetData())
			if watch != nil {
				watch(pl.Stdout.GetData())
			}
		case *openshellv1.ExecSandboxEvent_Stderr:
			stderr.Write(pl.Stderr.GetData())
		case *openshellv1.ExecSandboxEvent_Exit:
			out.exitCode, out.exited = int(pl.Exit.GetExitCode()), true
		}
	}
	if out.exited {
		// Measured on v0.1.2: no output event ever arrived after the exit event,
		// including after 10 MB of stdout. The protocol does not promise that order,
		// so the stream is read to its end anyway, for at most postExitGrace, and
		// anything that arrives is kept rather than dropped.
		grace := time.AfterFunc(postExitGrace, cancel)
		for {
			ev, err := stream.Receive()
			if err != nil {
				// Anything but the stream's own end (the grace cancelling it, a broken
				// connection) may have cut output the process wrote: both streams are
				// then marked cut rather than reported whole (review,
				// 2026-10-23).
				out.cutAfterExit = !errors.Is(err, io.EOF)
				break
			}
			switch pl := ev.GetPayload().(type) {
			case *openshellv1.ExecSandboxEvent_Stdout:
				stdout.Write(pl.Stdout.GetData())
				out.lateOutput = true
			case *openshellv1.ExecSandboxEvent_Stderr:
				stderr.Write(pl.Stderr.GetData())
				out.lateOutput = true
			}
		}
		grace.Stop()
		if out.lateOutput {
			slog.Warn("openshell exec: output arrived after the exit status and was kept", "sandbox", b.name)
		}
	}
	cancel()
	sendErr := <-sent
	_ = stream.CloseResponse()
	out.stdout, out.stdoutTruncated = stdout.Bytes(), stdout.Truncated() || out.cutAfterExit
	out.stderr, out.stderrTruncated = stderr.Bytes(), stderr.Truncated() || out.cutAfterExit
	switch {
	case out.exited:
		return out, nil
	case recvErr != nil:
		return out, fmt.Errorf("openshell exec: %w", recvErr)
	case sendErr != nil:
		return out, fmt.Errorf("openshell exec: the stream ended without an exit status: %w", sendErr)
	default:
		return out, errors.New("openshell exec: the stream ended without an exit status")
	}
}

// deleteLater deletes b off the caller's path: the delete call takes about 5 s once a
// sandbox is a second old, and a run's result does not wait for it. The name stays
// tracked, and the capacity admitted for the call ctx belongs to stays held
// (sandbox.HoldCapacity, review F14), until the gateway confirms the sandbox gone: the
// sandbox, and any process the run left in it, lives until then. A delete that gives up
// leaves both held for ReconcileOrphans to retry, rather than giving the capacity back
// while the sandbox lives on (review, 2026-10-23). Call it before
// the call returns.
func (p *Provider) deleteLater(ctx context.Context, b box) {
	hold := sandbox.HoldCapacity(ctx)
	p.quarantine.Hold(b.name, func() {
		p.leases.Untrack(b.name)
		hold()
	})
	go p.destroy(b)
}

// destroyAndWait deletes b and returns once the gateway confirms it gone, which may take
// a ReconcileOrphans pass: a session's teardown, whose end gives the session's capacity
// back.
func (p *Provider) destroyAndWait(b box) {
	gone := make(chan struct{})
	p.quarantine.Hold(b.name, func() {
		p.leases.Untrack(b.name)
		close(gone)
	})
	p.destroy(b)
	<-gone
}

// destroy deletes a sandbox whose name the caller holds in the quarantine, on its own
// context, so it still runs after the run's context has ended, retrying, and waits
// until the gateway no longer has it. Confirmed gone, the name is untracked and its
// capacity given back; otherwise both stay held and ReconcileOrphans retries it.
func (p *Provider) destroy(b box) {
	n, err := providerkit.Delete(deleteBudget, func(ctx context.Context) error { return p.deleteAndWait(ctx, b.name) })
	if !p.quarantine.Done(b.name, err == nil) {
		slog.Error("openshell: sandbox not confirmed deleted; its capacity stays held until ReconcileOrphans confirms it gone",
			"sandbox", b.name, "id", b.id, "attempts", n, "error", err)
	}
}

// deleteAndWait deletes a sandbox by name and, when the gateway only accepted the
// deletion, watches the name until the record is gone.
func (p *Provider) deleteAndWait(ctx context.Context, name string) error {
	resp, err := p.client.DeleteSandbox(ctx, connect.NewRequest(&openshellv1.DeleteSandboxRequest{WorkspaceScope: ws(), Name: name, AllowMissing: true}))
	if err != nil {
		return err
	}
	switch o := resp.Msg.GetOutcome(); o {
	case openshellv1.DeletionOutcome_DELETION_OUTCOME_COMPLETED, openshellv1.DeletionOutcome_DELETION_OUTCOME_ALREADY_ABSENT:
		return nil
	case openshellv1.DeletionOutcome_DELETION_OUTCOME_ACCEPTED:
	default:
		return fmt.Errorf("openshell delete sandbox: outcome %v", o)
	}
	for {
		_, err := p.client.GetSandbox(ctx, connect.NewRequest(&openshellv1.GetSandboxRequest{WorkspaceScope: ws(), Name: name}))
		if connect.CodeOf(err) == connect.CodeNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		if err := providerkit.Sleep(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
}

// Drain stops the session pool and deletes its members, ends every open session, then
// waits until no sandbox this provider created is left undeleted (every run has ended
// and every background delete has finished or given up), or ctx ends. A daemon calls
// it on shutdown, after it stops accepting runs.
func (p *Provider) Drain(ctx context.Context) error {
	// From here no sandbox is created and no session handed over: an open that already
	// has its sandbox deletes it, which the wait below covers, since a name stays
	// tracked until its delete. The pool's filler can then make no member, and one it
	// was making it deletes once it sees the pool stopped.
	p.sessions.Drain()
	poolErr := p.sessionPool.Load().Close(ctx)
	p.sessions.EndAll(sandbox.SessionShutdown)
	// A create already past its check is waited for until its name is tracked.
	select {
	case <-p.sessions.Opened():
	case <-ctx.Done():
		return errors.Join(poolErr, fmt.Errorf("openshell: sandboxes still being created: %w", ctx.Err()))
	}
	if err := p.leases.Wait(ctx); err != nil {
		return errors.Join(poolErr, fmt.Errorf("openshell: sandboxes %w", err))
	}
	return poolErr
}

// ReconcileOrphans deletes the plimsoll sandboxes no live run can be using:
//   - this instance's own that no run tracks: a create whose answer never arrived, or a
//     delete whose retries all failed. Names are tracked before a create is sent, so an
//     in-flight run is never touched;
//   - another instance's, once the gateway's creation time plus the lifetime its
//     creator declared plus staleMargin has passed: what a crashed daemon left behind.
//     One with no creation time or no valid declaration is never touched.
//
// A sandbox already being deleted is left alone. It returns how many deletions the
// gateway accepted.
func (p *Provider) ReconcileOrphans(ctx context.Context) (int, error) {
	// Quarantined sandboxes first, whatever their age: each still holds the capacity of
	// the call that made it, given back once the gateway confirms it gone.
	deleted, stillHeld := p.quarantine.Retry(func(name string) error {
		dctx, cancel := context.WithTimeout(ctx, deleteBudget)
		defer cancel()
		return p.deleteAndWait(dctx, name)
	})
	if stillHeld != nil {
		slog.Error("openshell: quarantined sandboxes still not confirmed deleted; their capacity stays held", "error", stillHeld)
	}
	token := ""
	for page := 0; page < maxListPages; page++ {
		resp, err := p.client.ListSandboxes(ctx, connect.NewRequest(&openshellv1.ListSandboxesRequest{
			WorkspaceScope: ws(),
			PageSize:       100,
			PageToken:      token,
			LabelSelector:  runLabel + "=1",
		}))
		if err != nil {
			return deleted, errors.Join(stillHeld, fmt.Errorf("openshell list sandboxes: %w", err))
		}
		for _, sb := range resp.Msg.GetSandboxes() {
			name := sb.GetMetadata().GetName()
			if !p.orphaned(sb, time.Now()) {
				continue
			}
			dr, err := p.client.DeleteSandbox(ctx, connect.NewRequest(&openshellv1.DeleteSandboxRequest{WorkspaceScope: ws(), Name: name, AllowMissing: true}))
			if err != nil {
				slog.Error("openshell: failed to delete orphaned sandbox", "sandbox", name, "error", err)
				continue
			}
			if o := dr.Msg.GetOutcome(); o == openshellv1.DeletionOutcome_DELETION_OUTCOME_ACCEPTED || o == openshellv1.DeletionOutcome_DELETION_OUTCOME_COMPLETED {
				slog.Warn("openshell: deleted orphaned sandbox", "sandbox", name, "instance", sb.GetMetadata().GetLabels()[instanceLabel],
					"created", sb.GetMetadata().GetCreatedTime().AsTime())
				deleted++
			}
		}
		if token = resp.Msg.GetNextPageToken(); token == "" {
			return deleted, stillHeld
		}
	}
	return deleted, errors.Join(stillHeld, fmt.Errorf("openshell list sandboxes: more than %d pages", maxListPages))
}

// orphaned reports whether ReconcileOrphans may delete sb at now.
func (p *Provider) orphaned(sb *openshellv1.Sandbox, now time.Time) bool {
	meta := sb.GetMetadata()
	labels := meta.GetLabels()
	if labels[runLabel] != "1" || sb.GetStatus().GetPhase() == openshellv1.SandboxPhase_SANDBOX_PHASE_DELETING {
		return false
	}
	if labels[instanceLabel] == p.instance {
		return !p.leases.Tracked(meta.GetName())
	}
	// Unsigned and 32-bit: no sign, and seconds times a nanosecond cannot overflow.
	secs, err := strconv.ParseUint(labels[lifetimeLabel], 10, 32)
	if err != nil || secs == 0 || meta.GetCreatedTime() == nil {
		return false
	}
	// The creation time is the gateway's, so the age is read on the gateway's clock:
	// a local clock running fast would otherwise delete a live sandbox.
	skew, known := p.gatewaySkew()
	if !known {
		return false
	}
	return now.Add(skew).After(meta.GetCreatedTime().AsTime().Add(time.Duration(secs)*time.Second + p.staleAfter))
}

// skewSlack is how far a creation time may fall outside the local window around a
// create before it counts as skew: a gateway that records whole seconds reports a
// time up to a second before the create was issued.
const skewSlack = time.Second

// clockSkew estimates the gateway's clock minus this process's from one create: the
// gateway stamped created between issued and ready on its own clock, so a time
// outside that window (by more than skewSlack) is skew, and one inside it is none.
func clockSkew(issued, ready time.Time, created *timestamppb.Timestamp) (time.Duration, bool) {
	if created == nil {
		return 0, false
	}
	c := created.AsTime()
	switch {
	case c.Before(issued.Add(-skewSlack)):
		return c.Sub(issued), true
	case c.After(ready.Add(skewSlack)):
		return c.Sub(ready), true
	}
	return 0, true
}

// noteSkew records a measurement, and logs once when the clocks differ by more than
// a fifth of the margin that separates a live sandbox from an abandoned one.
func (p *Provider) noteSkew(d time.Duration) {
	p.skewMu.Lock()
	defer p.skewMu.Unlock()
	p.skew, p.skewKnown = d, true
	if d.Abs() > p.staleAfter/5 && !p.skewWarned {
		p.skewWarned = true
		slog.Warn("openshell: the gateway's clock differs from this host's; orphan ages use the gateway's",
			"skew", d.String(), "stale_margin", p.staleAfter.String())
	}
}

func (p *Provider) gatewaySkew() (time.Duration, bool) {
	p.skewMu.Lock()
	defer p.skewMu.Unlock()
	return p.skew, p.skewKnown
}

// sameStruct is proto.Equal for a Struct field, except that an absent Struct and an
// empty one are the same: a gateway may send back an empty driver config for none.
func sameStruct(got, want *structpb.Struct) bool {
	if len(got.GetFields()) == 0 && len(want.GetFields()) == 0 {
		return true
	}
	return proto.Equal(got, want)
}
