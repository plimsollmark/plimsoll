package server

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/plimsollmark/plimsoll/client"
	"github.com/plimsollmark/plimsoll/protocol"
	"github.com/plimsollmark/plimsoll/sandbox"
)

type fileInput struct {
	Path    string `json:"path" jsonschema:"A relative path, such as data/orders.csv."`
	Content string `json:"content" jsonschema:"The file's text."`
}

type runInput struct {
	Code     string      `json:"code" jsonschema:"The source code to run. Print what you need, or end with an expression to show its value."`
	Language string      `json:"language,omitempty"`
	Files    []fileInput `json:"files,omitempty" jsonschema:"Text files written into the working directory before the code runs, for data the code should read."`
	Sandbox  string      `json:"sandbox,omitempty" jsonschema:"A handle from open_sandbox, to run where earlier calls ran. Omit to run in a fresh sandbox."`
	Kit      string      `json:"kit,omitempty"`
	Trace    string      `json:"trace,omitempty" jsonschema:"Optional: an opaque ID tying this run to a log of yours, such as your coding session's ID; it is signed into the run's receipt. Letters, digits and . _ : - only, at most 64."`
}

// traceForm is the daemon's rule for a correlation id (protocol.TraceIDPattern); one
// outside it would be dropped there, leaving a run its caller meant to tag untagged, so it
// is refused here first.
var traceForm = regexp.MustCompile(protocol.TraceIDPattern)

type openInput struct {
	Kit string `json:"kit,omitempty"`
}

type runOutput struct {
	Summary          string `json:"summary" jsonschema:"The facts of this result in one sentence, for quoting."`
	Language         string `json:"language"`
	ExitCode         int    `json:"exitCode"`
	TimedOut         bool   `json:"timedOut"`
	Stdout           string `json:"stdout"`
	Stderr           string `json:"stderr"`
	Truncated        bool   `json:"truncated" jsonschema:"stdout or stderr was cut, by the daemon's cap or this server's."`
	StateKept        bool   `json:"stateKept" jsonschema:"This call's interpreter and sandbox were still running when it answered, so what it defined can be there for the next call with the same sandbox."`
	FreshInterpreter bool   `json:"freshInterpreter,omitempty" jsonschema:"This call's interpreter had just started: nothing earlier calls defined in this language exists."`
	FilesPersist     bool   `json:"filesPersist" jsonschema:"This call's sandbox was still running when it answered, so its files can be there for the next call."`
	FreshSandbox     bool   `json:"freshSandbox,omitempty" jsonschema:"This call ran in a newly opened sandbox: no file an earlier call wrote is there."`
	SandboxReplaced  string `json:"sandboxReplaced,omitempty" jsonschema:"What became of this handle's earlier sandbox before this call, which then ran in a new one: ended, and why, or given up with its end unknown. Nothing from the earlier one is there."`
	SandboxEnded     string `json:"sandboxEnded,omitempty" jsonschema:"Why this call's sandbox ended as it answered: its files and state are gone, and the handle's next call starts a new sandbox."`
	Isolation        string `json:"isolation"`
	// IsolationQualification is the sentence the daemon's provider states beside the tier,
	// from the checked record, so a result never names the tier without it.
	IsolationQualification string   `json:"isolationQualification,omitempty" jsonschema:"The sentence the daemon's provider requires beside the isolation tier, when it states one. Repeat it to the user wherever you repeat the tier."`
	SoftwareIdentity       string   `json:"softwareIdentity" jsonschema:"The image the daemon says ran the code, or empty when it states none."`
	RecordSHA256           string   `json:"recordSha256" jsonschema:"SHA-256 of the run record the client checked; get_record returns it."`
	Receipt                *Receipt `json:"receipt,omitempty" jsonschema:"What became of the run's record: absent when no receipts are configured."`
	Pictures               []string `json:"pictures,omitempty" jsonschema:"The titles of the images returned beside this result, in order."`
	PictureNotes           []string `json:"pictureNotes,omitempty" jsonschema:"What became of output lines meant as pictures that gave no image."`
	PictureLinks           []string `json:"pictureLinks,omitempty" jsonschema:"Where the user can open each picture, in the order of pictures."`

	pics []Picture
	// warm says a call without a handle ran in a sandbox the daemon kept ready (the
	// answer's warm), which the summary states.
	warm bool
	// granted says the call carried the server's grant, which the summary states.
	granted bool
}

func (o runOutput) attached() []Picture { return o.pics }

type openOutput struct {
	Summary                string   `json:"summary"`
	Sandbox                string   `json:"sandbox"`
	Languages              []string `json:"languages"`
	Isolation              string   `json:"isolation"`
	IsolationQualification string   `json:"isolationQualification,omitempty" jsonschema:"The sentence the daemon's provider requires beside the isolation tier, when it states one. Repeat it to the user wherever you repeat the tier."`
	ExpiresAt              string   `json:"expiresAt" jsonschema:"When the daemon ends the sandbox, RFC 3339 UTC; a call after it runs in a new one, with freshSandbox set."`
	Kit                    string   `json:"kit,omitempty" jsonschema:"The kit written into the sandbox with its first run_code call, and again into any sandbox that replaces it."`
}

type handleInput struct {
	Sandbox string `json:"sandbox" jsonschema:"The handle open_sandbox returned."`
}

type closeOutput struct {
	Summary        string `json:"summary"`
	Sandbox        string `json:"sandbox"`
	Deleted        bool   `json:"deleted" jsonschema:"The daemon confirmed the sandbox is gone. The handle stops working either way."`
	Receipts       string `json:"receipts,omitempty" jsonschema:"With receipts on, after a confirmed deletion: closed (every signed close of the handle's sandboxes is stored, so their receipt files are whole), incomplete, or unknown (an earlier sandbox of the handle was still being closed)."`
	ReceiptsReason string `json:"receiptsReason,omitempty"`
}

type recordInput struct {
	RecordSHA256 string `json:"recordSha256" jsonschema:"The recordSha256 a run_code result or failure gave."`
}

type recordJSON struct {
	Version          int    `json:"version"`
	RequestSHA256    string `json:"requestSha256"`
	ResultSHA256     string `json:"resultSha256"`
	Provider         string `json:"provider"`
	Isolation        string `json:"isolation"`
	Environment      string `json:"environment"`
	SoftwareIdentity string `json:"softwareIdentity"`
	SoftwareRuleID   string `json:"softwareRuleId"`
	Policy           string `json:"policy"`
	StartedUnixMs    int64  `json:"startedUnixMs"`
	EndedUnixMs      int64  `json:"endedUnixMs"`
	Session          string `json:"session"`
	Sequence         uint64 `json:"sequence"`
	PreviousSHA256   string `json:"previousSha256"`
	Unanswered       string `json:"unanswered"`
	Instance         string `json:"instance"`
	// From record version 5.
	IsolationQualification string `json:"isolationQualification"`
	Warm                   bool   `json:"warm"`
	DaemonVersion          string `json:"daemonVersion"`
	SHA256                 string `json:"sha256"`
}

type recordOutput struct {
	Summary string     `json:"summary"`
	Record  recordJSON `json:"record"`
	Receipt *Receipt   `json:"receipt,omitempty" jsonschema:"Where the signed record is kept, when receipts are configured."`
}

type daemonInfo struct {
	Provider         string   `json:"provider"`
	Isolation        string   `json:"isolation"`
	Protocol         uint32   `json:"protocol"`
	Languages        []string `json:"languages" jsonschema:"What run_code without a sandbox can run."`
	Sessions         bool     `json:"sessions"`
	SandboxLanguages []string `json:"sandboxLanguages,omitempty" jsonschema:"What a sandbox from open_sandbox can run."`
}

type infoOutput struct {
	Summary          string      `json:"summary"`
	Server           string      `json:"server"`
	Version          string      `json:"version"`
	Tools            []string    `json:"tools"`
	SurfaceDigest    string      `json:"surfaceDigest"`
	StaleCheck       string      `json:"staleCheck"`
	MinimumIsolation string      `json:"minimumIsolation"`
	SoftwareRule     string      `json:"softwareRule,omitempty"`
	Daemon           *daemonInfo `json:"daemon,omitempty"`
	DaemonError      string      `json:"daemonError,omitempty"`
}

func (s *Server) register() {
	langs := names(s.cfg.Languages)
	runSchema, err := jsonschema.For[runInput](nil)
	if err != nil {
		panic(err)
	}
	runSchema.Properties["code"].MinLength = ptr(1)
	runSchema.Properties["language"].Enum = anys(langs)
	runSchema.Properties["language"].Description = fmt.Sprintf("The language of code: %s. Default %q; in a sandbox, the first language it runs; on a daemon that runs JavaScript snippets only, JavaScript.", joinNames(s.cfg.Languages), langs[0])
	runSchema.Properties["files"].MaxItems = ptr(MaxFiles)
	runSchema.Properties["sandbox"].Pattern = `^sbx_[A-Za-z0-9_-]{22}$`
	openSchema, err := jsonschema.For[openInput](nil)
	if err != nil {
		panic(err)
	}
	if len(s.cfg.Kits) == 0 {
		// With nothing configured, the surface is exactly what it was before kits.
		delete(runSchema.Properties, "kit")
		if openSchema, err = jsonschema.For[struct{}](nil); err != nil {
			panic(err)
		}
	} else {
		var kits []string
		var lines []string
		for _, k := range s.cfg.Kits {
			kits = append(kits, k.Name)
			lines = append(lines, k.Name+": "+k.Description)
		}
		note := ""
		if s.cfg.KitsNote != "" {
			note = s.cfg.KitsNote + " "
		}
		desc := "A kit whose files are written into the working directory before the code runs. " + note + strings.Join(lines, " ")
		for _, schema := range []*jsonschema.Schema{runSchema, openSchema} {
			schema.Properties["kit"].Enum = anys(kits)
			schema.Properties["kit"].Description = desc
		}
		// Said once, under run_code: the kit list is long, and both tools travel in every list.
		openSchema.Properties["kit"].Description = "A kit written into the sandbox with its first run_code call (and again if the sandbox is replaced); run_code's kit says what each kit holds."
	}
	handleSchema, err := jsonschema.For[handleInput](nil)
	if err != nil {
		panic(err)
	}
	handleSchema.Properties["sandbox"].Pattern = `^sbx_[A-Za-z0-9_-]{22}$`
	recordSchema, err := jsonschema.For[recordInput](nil)
	if err != nil {
		panic(err)
	}
	recordSchema.Properties["recordSha256"].Pattern = `^[0-9a-f]{64}$`

	runOutSchema, err := jsonschema.For[runOutput](nil)
	if err != nil {
		panic(err)
	}
	if s.cfg.Pictures == nil {
		delete(runOutSchema.Properties, "pictures")
		delete(runOutSchema.Properties, "pictureNotes")
	}
	if s.cfg.Pictures == nil || s.cfg.PictureLink == nil {
		delete(runOutSchema.Properties, "pictureLinks")
	}
	openOutSchema, err := jsonschema.For[openOutput](nil)
	if err != nil {
		panic(err)
	}
	if len(s.cfg.Kits) == 0 {
		delete(openOutSchema.Properties, "kit")
	}

	network, api := "with no network access", ""
	if s.plan != nil {
		network = "with no network access except, without sandbox, the one web API described below,"
		api = "\n\n" + s.plan.apiText(s.cfg.Languages)
	}
	addTool(s, &mcp.Tool{
		Name:  "run_code",
		Title: "Run code in plimsoll",
		Description: fmt.Sprintf("Run %s in an isolated sandbox %s and return its exit code, stdout and stderr. ", joinNames(s.cfg.Languages), network) +
			"The value of the code's last expression is printed, as in a notebook, so the last line can simply name what you want to see. " +
			"Without sandbox, the call uses a fresh sandbox and interpreter and nothing is kept. With sandbox set to a handle from open_sandbox, the call runs in that sandbox, " +
			"which keeps an interpreter per language and its files between calls: stateKept and filesPersist say what can survive to the next call, freshInterpreter and freshSandbox say what did not survive to this one. " +
			"Calls to one sandbox run one at a time, so send a call that needs an earlier call's effect only after that call has answered. " +
			"To give the code data, such as another tool's output, pass it in files rather than pasting it into the code. " +
			"A program that fails is a result with its exit code. A tool error says in ran whether anything ran: \"no\" is safe to retry after fixing the cause, \"maybe\" is not. " +
			"Every result names the isolation tier the code ran behind and the run record's sha256." + runLimit(s.cfg.RunTimeout, s.cfg.TaskTimeout, s.plan != nil) + api,
		InputSchema:  runSchema,
		OutputSchema: runOutSchema,
		Annotations:  &mcp.ToolAnnotations{DestructiveHint: ptr(true), OpenWorldHint: ptr(false)},
	}, s.runCode)

	addTool(s, &mcp.Tool{
		Name:  "open_sandbox",
		Title: "Open a plimsoll sandbox that keeps state",
		Description: "Opens a sandbox whose run_code calls keep files and an interpreter per language between calls, and returns its handle once the daemon has opened it; " +
			"pass the handle as run_code's sandbox, and close it with close_sandbox when done. " +
			fmt.Sprintf("At most %d are open at once: past that the open is refused, nothing is closed for room, and the refusal lists the idle sandboxes in idleSandboxes, which close_sandbox can delete to make room. ", s.cfg.MaxSandboxes) +
			shareSentence(s.cfg) +
			"Fails, saying so, when the daemon keeps no sessions; run_code without sandbox still works then.",
		InputSchema:  openSchema,
		OutputSchema: openOutSchema,
		Annotations:  &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
	}, s.openSandbox)

	addTool(s, &mcp.Tool{
		Name:        "close_sandbox",
		Title:       "Close a plimsoll sandbox",
		Description: "Closes a sandbox from open_sandbox, deleting its files and interpreter state. The handle stops working; deleted says whether the daemon confirmed the deletion.",
		InputSchema: handleSchema,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true), IdempotentHint: true, OpenWorldHint: ptr(false)},
	}, s.closeSandbox)

	addTool(s, &mcp.Tool{
		Name:  "get_record",
		Title: "Get a run record",
		Description: "Returns the run record of a run_code call by its sha256: digests of the request as sent and the result as returned, " +
			"the provider, isolation tier, image identity and policy the daemon stated, and the start and end times. " +
			fmt.Sprintf("The client recomputed it before the result was returned. This server keeps the last %d records in memory until it restarts.", KeptRecords),
		InputSchema: recordSchema,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: ptr(false)},
	}, s.getRecord)

	addTool(s, &mcp.Tool{
		Name:  "server_info",
		Title: "Describe this server and its daemon",
		Description: "Returns this server's version and its tools, with a digest of their names, descriptions and schemas, and what the plimsoll daemon states: " +
			"its provider, isolation tier, languages and whether it keeps sessions. If a tool listed here is not one you can call, your host's tool list is out of date.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: ptr(false)},
	}, s.serverInfo)
}

func anys(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// receiptFor says what became of a checked run's record, given the error that came
// with its result (nil, or ErrNotRecorded); nil when nothing records.
func (s *Server) receiptFor(rec *sandbox.RunRecord, err error) *Receipt {
	switch {
	case s.receipts != nil && rec != nil:
		return s.receipts.receiptOf(rec.SHA256, err)
	case s.cfg.Recorder == nil:
		return nil
	case err != nil:
		return &Receipt{Status: "failed", Reason: shown(err)}
	default:
		return &Receipt{Status: "stored"}
	}
}

// admitRun admits one call that runs code (run_code's, or an ExtendRun tool's): refused
// when its receipts could not be kept or the server already holds MaxOutstanding such
// calls; release gives the place back.
func (s *Server) admitRun(ctx context.Context) (release func(), f *failure) {
	if f := s.full(s.shareOfCall(ctx)); f != nil {
		return nil, f
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.stopped:
		return nil, shuttingDown
	case s.outstanding >= MaxOutstanding:
		return nil, refused(sandbox.RefusalCapacity, "this server already holds %d calls that run code; wait for their answers", MaxOutstanding)
	}
	app := ""
	if g := s.grantLocked(ctx); g != nil {
		// A call that answered with a ticket no longer holds one of the remote transport's
		// slots, which keep one app from taking every place, so the share is kept here too.
		if app = g.group; s.runningBy[app] >= MaxOutstanding/2 {
			return nil, refused(sandbox.RefusalCapacity, "this approved app already has %d calls running code here, its share; wait for their answers", s.runningBy[app])
		}
	}
	s.outstanding++
	s.runningBy[app]++
	return func() {
		s.mu.Lock()
		s.outstanding--
		s.runningBy[app]-- // one entry per approved app, of which there are a handful
		s.mu.Unlock()
	}, nil
}

// full refuses, before anything is sent, work whose receipts could not be kept: past the
// directory's limit, or past the share of the receipts its calls count against.
func (s *Server) full(share string) *failure {
	if s.receipts == nil {
		return nil
	}
	if err := s.receipts.Full(share); err != nil {
		return refused(sandbox.RefusalCapacity, "%s", shown(err))
	}
	return nil
}

// checkInput refuses, before anything is sent, a call this server would not send. An
// omitted language is returned empty: a fresh call takes the server's first, a sandbox
// call its sandbox's first.
func (s *Server) checkInput(in runInput) (sandbox.Language, []sandbox.File, *failure) {
	lang := sandbox.Language(in.Language)
	if in.Trace != "" && !traceForm.MatchString(in.Trace) {
		return "", nil, refused(sandbox.RefusalRequest, "trace must be 1 to 64 letters, digits or . _ : -")
	}
	if lang != "" && !slices.Contains(s.cfg.Languages, lang) {
		return "", nil, refused(sandbox.RefusalRequest, "this server runs %s, not %s", joinNames(s.cfg.Languages), in.Language)
	}
	if len(in.Code) > MaxCodeBytes {
		return "", nil, refused(sandbox.RefusalRequest, "the code is %d bytes; this server takes at most %d", len(in.Code), MaxCodeBytes)
	}
	total := 0
	files := make([]sandbox.File, 0, len(in.Files))
	for _, f := range in.Files {
		if f.Path == ".plimsoll" || strings.HasPrefix(f.Path, ".plimsoll/") {
			return "", nil, refused(sandbox.RefusalRequest, "%q is under .plimsoll/, which the sandbox's runner reserves", f.Path)
		}
		total += len(f.Content)
		files = append(files, sandbox.File{Path: f.Path, Content: f.Content})
	}
	if total > MaxFileBytes {
		return "", nil, refused(sandbox.RefusalRequest, "the files hold %d bytes; this server takes at most %d", total, MaxFileBytes)
	}
	if in.Kit == "" {
		return lang, files, nil
	}
	k := s.kit(in.Kit)
	if k == nil {
		return "", nil, refused(sandbox.RefusalRequest, "this server has no kit %q", in.Kit)
	}
	withKit, f := withKitFiles(k, files, len(in.Code))
	return lang, withKit, f
}

// withCallFiles puts the embedder's call files (SetCallFiles) before a call's own. A call
// file at one of their paths is refused, and so is a call they leave no room for.
func (s *Server) withCallFiles(files []sandbox.File, code int) ([]sandbox.File, *failure) {
	if s.callFiles == nil {
		return files, nil
	}
	theirs := s.callFiles()
	if len(theirs) == 0 {
		return files, nil
	}
	total, at := code, map[string]bool{}
	for _, f := range theirs {
		at[f.Path] = true
		total += len(f.Content)
	}
	for _, f := range files {
		if at[f.Path] {
			return nil, refused(sandbox.RefusalRequest, "%q is a file this server writes into every call; give your file another path", f.Path)
		}
		total += len(f.Content)
	}
	out := append(slices.Clone(theirs), files...)
	if limit := sandbox.MaxProjectBytes - (16 << 10); total > limit || len(out) > MaxFiles {
		return nil, refused(sandbox.RefusalRequest, "the files this server writes into every call and this call's files and code hold %d bytes in %d files; a call takes at most %d bytes in %d files", total, len(out), limit, MaxFiles)
	}
	return out, nil
}

// kit is the configured kit named name, or nil.
func (s *Server) kit(name string) *Kit {
	for i := range s.cfg.Kits {
		if s.cfg.Kits[i].Name == name {
			return &s.cfg.Kits[i]
		}
	}
	return nil
}

// withKitFiles puts k's files before a call's own. A call file at a kit file's path
// is dropped when its content is the same (another kit sharing a library) and refused
// otherwise; so is a call the kit leaves no room for.
func withKitFiles(k *Kit, files []sandbox.File, code int) ([]sandbox.File, *failure) {
	total, mine := code, map[string]string{}
	for _, f := range k.Files {
		mine[f.Path] = f.Content
		total += len(f.Content)
	}
	out := slices.Clone(k.Files)
	for _, f := range files {
		if content, ok := mine[f.Path]; ok {
			if content != f.Content {
				return nil, refused(sandbox.RefusalRequest, "%q is a file of kit %s; give your file another path", f.Path, k.Name)
			}
			continue
		}
		out = append(out, f)
		total += len(f.Content)
	}
	// The runner's own two files need a little room too.
	if limit := sandbox.MaxProjectBytes - (16 << 10); total > limit || len(out) > MaxFiles {
		return nil, refused(sandbox.RefusalRequest, "kit %s and this call's files and code hold %d bytes in %d files; a call takes at most %d bytes in %d files", k.Name, total, len(out), limit, MaxFiles)
	}
	return out, nil
}

func (s *Server) runCode(ctx context.Context, in runInput) (runOutput, *failure) {
	lang, files, f := s.checkInput(in)
	if f != nil {
		return runOutput{}, f
	}
	if files, f = s.withCallFiles(files, len(in.Code)); f != nil {
		return runOutput{}, f
	}
	release, f := s.admitRun(ctx)
	if f != nil {
		return runOutput{}, f
	}
	defer release()
	ctx = client.NewTraceContext(ctx, in.Trace)
	// A call without a sandbox runs under the host's cancellation, as its tool call does: a
	// user who stops it stops the run, which is answered as one that may have run, and
	// nothing kept is lost, since a fresh sandbox keeps nothing. Over stdio that is
	// notifications/cancelled (what an app sends for its user's Escape, when it sends one)
	// or a closed stdin. Over an HTTP endpoint without sessions, as plimsoll-mcp's is, the
	// SDK ends ctx when it sees the request end, from revision 2026-07-28 on
	// (PropagateRequestCancellation); at an older one it does not, and a cancel message, a
	// request of its own there, reaches no call at any revision. A sandbox call is detached
	// from it (runIn): cutting a session's call off gives up the session, and with it every
	// file and state of earlier calls, so only the deadline, shutdown and a revoked grant
	// end it (hunt-quality-49, 2026-11-20).
	if in.Sandbox == "" && s.plan != nil {
		if ctx.Value(ticketKey{}) != nil {
			// tickets read these arguments as naming a sandbox, and no longer follows the request.
			return runOutput{}, refused(sandbox.RefusalRequest, "the sandbox argument reads two ways, as a handle and as none; send it once as a string, or leave it out")
		}
		// A call that carries the grant is also canceled when this server learns that the
		// HTTP request it arrived on has ended (FollowRequest), at every revision: once that
		// is gone an endpoint without sessions cannot deliver the answer, the call has no
		// ticket to keep it for, and code nobody waits for must not go on calling the
		// installer's API. For an older revision this departs from the 2025-11-25 transport
		// specification's recommendation against treating a disconnection as a cancellation.
		if request, ok := ctx.Value(requestKey{}).(context.Context); ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(request, cancel)()
			// A request already over is refused here, nothing sent: AfterFunc cancels from a
			// goroutine of its own, which need not run before the code is sent below, and
			// what the code does to the API before the cancel arrives stays done.
			if request.Err() != nil {
				return runOutput{}, refused(sandbox.RefusalCapacity, "the HTTP request this call arrived on had ended before its code was sent")
			}
		}
		return s.runGranted(ctx, lang, in.Code, files)
	}
	if in.Sandbox == "" {
		return s.runFresh(ctx, lang, in.Code, files)
	}
	return s.runIn(ctx, in.Sandbox, lang, in.Code, files)
}

func (s *Server) output(ctx context.Context, lang sandbox.Language, exit int, timedOut bool, stdout, stderr string, moreOut, moreErr bool, isolation sandbox.IsolationClass, software string, rec *sandbox.RunRecord) runOutput {
	out := runOutput{Language: string(lang), ExitCode: exit, TimedOut: timedOut, Isolation: isolation.String(), SoftwareIdentity: software}
	if s.cfg.Pictures != nil {
		var pics []Picture
		stdout, stderr, pics, out.PictureNotes = s.cfg.Pictures(stdout, stderr)
		out.pics, out.Pictures = keepPictures(pics, &out.PictureNotes)
		out.PictureLinks = s.pictureLinks(out.pics)
	}
	var c1, c2 bool
	out.Stdout, c1 = cut(stdout, s.cfg.MaxOutputBytes, moreOut)
	out.Stderr, c2 = cut(stderr, s.cfg.MaxOutputBytes, moreErr)
	out.Truncated = c1 || c2
	if rec != nil {
		s.keep(ctx, rec)
		out.RecordSHA256 = rec.SHA256
		out.IsolationQualification = rec.IsolationQualification
	}
	return out
}

func summarize(out *runOutput, sandboxHandle string) {
	how := fmt.Sprintf("exited %d", out.ExitCode)
	if out.TimedOut {
		how = fmt.Sprintf("timed out (exit %d)", out.ExitCode)
	}
	where := "It ran in a fresh sandbox; nothing is kept."
	if out.warm {
		where = "It ran in a sandbox of its own that the daemon had ready before the call and deleted after it; nothing is kept."
	}
	if out.granted {
		where = "It ran in a fresh sandbox, with the API this server's grant allows; nothing is kept."
	}
	if sandboxHandle != "" {
		where = "It ran in sandbox " + sandboxHandle
		if out.FreshSandbox {
			where += ", newly opened (no earlier file is there)"
		}
		if out.SandboxReplaced != "" {
			where += "; the handle's earlier sandbox " + out.SandboxReplaced + ", so this call ran in a new one"
		}
		if out.FreshInterpreter {
			where += ", in a new interpreter (nothing earlier calls defined exists)"
		}
		where += fmt.Sprintf("; state kept for the next call: %t, files kept: %t.", out.StateKept, out.FilesPersist)
		if out.SandboxEnded != "" {
			where += " This call's sandbox ended as it answered (" + out.SandboxEnded + "): its files and state are gone; the handle's next run_code starts a new sandbox."
		}
	}
	cutNote := ""
	if out.Truncated {
		cutNote = " Output was cut; truncated is true."
	}
	if out.Receipt != nil && out.Receipt.Status == "failed" {
		cutNote += " The code ran and this is its checked result, but keeping its record failed: " + out.Receipt.Reason + "."
	}
	switch n := len(out.Pictures); {
	case n == 1:
		cutNote += " One picture is attached as an image."
	case n > 1:
		cutNote += fmt.Sprintf(" %d pictures are attached as images.", n)
	}
	if len(out.PictureLinks) > 0 {
		cutNote += " pictureLinks says where the user can open each."
	}
	if len(out.PictureNotes) > 0 {
		cutNote += " Some picture lines gave no image; pictureNotes says why."
	}
	out.Summary = fmt.Sprintf("The %s code %s behind the %q isolation tier (%s).%s %s%s Run record sha256 %s; get_record returns the record.",
		out.Language, how, out.Isolation, tierNote, statesBeside(out.IsolationQualification), where, cutNote, out.RecordSHA256)
}

// statesBeside is the sentence a provider states beside its tier, as a summary carries it
// right after the tier: "" when it states none.
func statesBeside(q string) string {
	if q == "" {
		return ""
	}
	return " The daemon states beside that tier: " + q
}

// runFresh runs the code once, by itself, as a Run cell: the daemon runs it in a
// sandbox it keeps ready when one is waiting (prefer_warm), else in one made for it, as
// a project whose runner prints the last expression as a session cell does, or on a
// daemon that runs only snippets (wasm) as a JavaScript snippet.
func (s *Server) runFresh(ctx context.Context, lang sandbox.Language, code string, files []sandbox.File) (runOutput, *failure) {
	info, err := s.describe(ctx)
	if err != nil {
		return runOutput{}, s.failed(ctx, err)
	}
	if lang == "" {
		lang = s.cfg.Languages[0]
		if !info.SupportsProject && slices.Contains(s.cfg.Languages, sandbox.LanguageJavaScript) {
			lang = sandbox.LanguageJavaScript
		}
	}
	if !info.SupportsProject {
		if lang != sandbox.LanguageJavaScript || len(files) > 0 {
			return runOutput{}, refused(sandbox.RefusalUnsupported, "the daemon (%s) runs JavaScript snippets only, without files", clipRunes(info.Sandbox, 100))
		}
	} else if langs := s.offered(info.Environments.Project); !slices.Contains(langs, lang) {
		return runOutput{}, refused(sandbox.RefusalUnsupported, "the daemon's image has no %s interpreter (it runs %s)", lang, clipRunes(fmt.Sprint(info.Environments.Project.Languages), 200))
	}
	run, _ := s.budgets(ctx)
	r, err := s.clientsFor(s.shareOfCall(ctx)).remote.RunCell(ctx, sandbox.CellRequest{Language: lang, Code: code, Files: files,
		Timeout: run, MinimumIsolation: s.cfg.MinimumIsolation, Software: s.cfg.Software}, client.CellOptions{PreferWarm: true})
	if !answered(err, r.Record) {
		s.forgetDescribeOn(err)
		return runOutput{}, s.failed(ctx, err)
	}
	// From here the result checked; only keeping its record can have failed (err).
	out := s.output(ctx, lang, r.ExitCode, r.TimedOut, r.Stdout, r.Stderr, r.StdoutTruncated, r.StderrTruncated, r.Isolation, r.SoftwareIdentity, r.Record)
	out.Receipt = s.receiptFor(r.Record, err)
	out.warm = r.Warm
	summarize(&out, "")
	return out, nil
}

func (s *Server) getRecord(ctx context.Context, in recordInput) (recordOutput, *failure) {
	s.mu.Lock()
	kr := s.records[recordKey(ctx, in.RecordSHA256)]
	s.mu.Unlock()
	r := kr.rec
	if r == nil {
		return recordOutput{}, refused(sandbox.RefusalRequest, "this server keeps no record %s: it keeps the last %d records it checked, in memory, until it restarts", in.RecordSHA256, KeptRecords)
	}
	rec := recordJSON{
		Version: r.Version, RequestSHA256: r.RequestSHA256, ResultSHA256: r.ResultSHA256, Provider: r.Provider, Isolation: r.Isolation,
		Environment: r.Environment, SoftwareIdentity: r.SoftwareIdentity, SoftwareRuleID: r.SoftwareRuleID, Policy: r.Policy,
		StartedUnixMs: r.Started.UnixMilli(), EndedUnixMs: r.Ended.UnixMilli(), Session: r.Session, Sequence: r.Sequence,
		PreviousSHA256: r.PreviousSHA256, Unanswered: r.Unanswered, Instance: r.Instance,
		IsolationQualification: r.IsolationQualification, Warm: r.Warm, DaemonVersion: r.DaemonVersion, SHA256: r.SHA256,
	}
	software := r.SoftwareIdentity
	if software == "" {
		software = "not stated"
	}
	summary := fmt.Sprintf("Run record %s (version %d): provider %s, isolation tier %q, software identity %s, ran %s to %s",
		r.SHA256, r.Version, r.Provider, r.Isolation, software, r.Started.UTC().Format(time.RFC3339Nano), r.Ended.UTC().Format(time.RFC3339Nano))
	if r.Session != "" {
		summary += fmt.Sprintf(", call %d of a session", r.Sequence)
	}
	if r.DaemonVersion != "" {
		summary += ", by plimsoll " + r.DaemonVersion
	}
	summary += "." + statesBeside(r.IsolationQualification)
	if r.Unanswered != "" {
		summary += fmt.Sprintf(" The call ended without an answer (%s); it may have run.", r.Unanswered)
	}
	out := recordOutput{Summary: summary, Record: rec}
	if s.receipts != nil {
		out.Receipt = s.receipts.receiptAt(r.SHA256, kr.line)
		if out.Receipt.Status == "stored" {
			out.Summary += fmt.Sprintf(" Its signed line is %s line %d (key %s…; session %s); plimsoll-attest verify-entry checks that line on its own.", out.Receipt.File, out.Receipt.Line, prefix(out.Receipt.KeyID), out.Receipt.Session)
		}
	}
	return out, nil
}

func (s *Server) serverInfo(ctx context.Context, _ struct{}) (infoOutput, *failure) {
	tools := make([]string, len(s.tools))
	for i, t := range s.tools {
		tools[i] = t.Name
	}
	slices.Sort(tools)
	out := infoOutput{
		Server: Name, Version: Version, Tools: tools, SurfaceDigest: SurfaceDigest(s.tools),
		StaleCheck: "Compare tools with the tools you can call from this server. If they differ, or a description differs from what you were given, " +
			"tell the user their MCP host is showing an old tool list and to reconnect or restart the plimsoll server.",
		MinimumIsolation: s.cfg.MinimumIsolation.String(),
		SoftwareRule:     s.cfg.Software.ID(),
	}
	// Read the daemon afresh: this is where a user checks what it states now.
	info, err := s.remote.Describe(ctx)
	line := ""
	if err != nil {
		out.DaemonError = shown(err)
		line = "The daemon did not answer Describe: " + shown(err)
	} else {
		s.mu.Lock()
		s.info = &info
		s.mu.Unlock()
		out.Daemon = &daemonInfo{Provider: info.Sandbox, Isolation: info.Isolation.String(), Protocol: info.Protocol, Languages: names(s.offered(info.Environments.Project)), Sessions: info.SupportsSessions}
		if !info.SupportsProject {
			out.Daemon.Languages = []string{string(sandbox.LanguageJavaScript)}
		}
		keeps := "does not keep"
		if info.SupportsSessions {
			keeps = "keeps"
			out.Daemon.SandboxLanguages = names(s.offered(info.SessionEnvironment))
		}
		line = fmt.Sprintf("The daemon runs %s at the %q tier (%s) and %s sessions.", info.Sandbox, info.Isolation, tierNote, keeps)
		// In the summary, not a field of daemonInfo: a field changes the tool's output schema and
		// with it the surface digest the recorded tour (examples/tour) is checked against.
		if info.IsolationQualification != "" {
			line += " It states beside that tier: " + info.IsolationQualification
		}
	}
	if p := s.plan; p != nil {
		// In the summary, as the qualification is: a field would change the output schema.
		var langs []string
		for _, l := range p.languages {
			langs = append(langs, languageName(l))
		}
		line += fmt.Sprintf(" Without a sandbox, run_code carries grant profile %q, set when this server was installed: its %s code can call that profile's routes of one web API.",
			p.profile, strings.Join(langs, " and "))
	}
	out.Summary = fmt.Sprintf("%s MCP server %s, tools %v, surface digest %s. %s", Name, Version, tools, out.SurfaceDigest, line)
	return out, nil
}

// shareSentence tells a remote connection its app's share of the cap (connectionShare).
func shareSentence(cfg Config) string {
	if !cfg.RequireGrant || cfg.MaxSandboxes < 2 {
		return ""
	}
	return fmt.Sprintf("Connections of the same approved app may hold at most %d of them together, so one app alone never fills the server. ", cfg.MaxSandboxes-1)
}

// runLimit states a call's time limit where a reader of run_code looks for it. On a server
// installed with a grant the longer time is a sandbox call's alone: a call without a sandbox
// carries the grant there and gets no ticket (tickets), so it keeps the ordinary limit.
func runLimit(d, tasks time.Duration, granted bool) string {
	if d <= 0 {
		return ""
	}
	limit := fmt.Sprintf(" Each call may run for %d seconds; one that runs longer stops with timedOut set, and in a sandbox its interpreter state is lost while its files stay.", int(d.Round(time.Second).Seconds()))
	if tasks > 0 {
		which := "the limit"
		if granted {
			which = "the limit for a call in a sandbox"
		}
		limit += fmt.Sprintf(" In an app that supports MCP tasks %s is up to %d seconds, as far as the daemon allows.", which, int(tasks.Seconds()))
	}
	return limit
}
