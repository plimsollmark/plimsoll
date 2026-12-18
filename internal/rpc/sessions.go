package rpc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/settings"
	"github.com/plimsollmark/plimsoll/internal/wireenum"
	"github.com/plimsollmark/plimsoll/record"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// SessionConfig is the operator's session settings. Sessions are off unless
// MaxSessions is positive, since a session holds a sandbox between calls.
type SessionConfig struct {
	MaxSessions int // open sessions at once, daemon-wide; 0 = sessions off
	// MaxPerCaller is how many of them one principal may hold, suspended ones
	// included; 0 = no cap beyond MaxSessions. A suspended session holds no
	// concurrency slot, so the per-caller concurrency cap alone does not stop one
	// caller from taking every place.
	MaxPerCaller int
	// MaxPerOwner is how many of a principal's sessions one owner (the end user a
	// session is for, OpenSessionRequest.owner) may hold; 0 = no per-owner cap. At
	// the cap, an open closes that owner's least recently used session with no call
	// in progress, so an app running as many processes keeps each user to the cap
	// without locking a user out of new conversations until an old one expires.
	MaxPerOwner int
	Lifetime    time.Duration // absolute, from open; a request may ask for less
	IdleTimeout time.Duration // a session idle this long is suspended; a request may ask for less
	DiskBytes   int64         // what a session's calls may leave behind; 0 = no bound
	// KeptAnswerBytes is the largest answer (the proto size of a call's RunResponse) a
	// session keeps in memory after its call, so that a takeover across that call's lost
	// answer gets it back (SANDBOX_SESSION_KEPT_ANSWER_BYTES); 0 keeps none. A larger
	// answer leaves only its record.
	KeptAnswerBytes int
	// KeptAnswersTotalBytes bounds the kept answers of every session together
	// (SANDBOX_SESSION_KEPT_ANSWERS_TOTAL_BYTES); 0 keeps none. An answer that would
	// take the total past it is not kept (its record still is); a dropped answer gives
	// its bytes back. Without it the daemon could hold MaxSessions times
	// KeptAnswerBytes of guest output, which no memory budget counts.
	KeptAnswersTotalBytes int64
	// RepeatHint lets a caller ask for the repeat hint at open (SANDBOX_SESSION_REPEAT_HINT);
	// off by default, and a caller's ask is then ignored. RepeatHintN is the streak at which
	// the hint is given (SANDBOX_SESSION_REPEAT_HINT_N; a convention, not a measured best).
	RepeatHint  bool
	RepeatHintN int
	// Pool is how many sandboxes the provider keeps ready for sessions
	// (SANDBOX_SESSION_POOL), 0 = none: Describe states it, and a warm-only open is
	// refused at once without one.
	Pool int
}

// tombstoneTTL is how long a session that ended by itself stays collectable: its
// owner's CloseSession still gets the final call count and last record, which a
// harness needs to prove the chain was not cut. It only has to outlast the gap
// between the end and a running client's close; ten minutes is a judgment, not a
// measurement, and the rate limit on OpenSession bounds how many can pile up.
const tombstoneTTL = 10 * time.Minute

// sessionSuspendBudget bounds an idle suspend. It sits above the provider's own
// bound, so a slow stop is the provider's to report: that bound is sandbox.SuspendBound,
// which every in-tree provider's stop or pause is held under where its number is
// declared, and this budget is computed from it, so the two cannot part (until
// 2026-11-20 this was 90 s typed beside a comment naming openshell's 60 s,
// hunt-quality-58). The margin beyond the bound is a judgment, not a measurement. A
// variable for tests; a close's budget is its own (sessionOrphanCloseBudget), so a pause
// that spends this one leaves the close after it a whole budget.
var sessionSuspendBudget = sandbox.SuspendBound + sessionSuspendMargin

// sessionSuspendMargin is what the daemon allows an idle suspend beyond the provider's
// own bound: the wait for the session's turn and the provider's own report.
const sessionSuspendMargin = 30 * time.Second

// sessionOpenCharge is what an open on a provider billed by the second reserves for
// itself, besides the idle time after it: its sandbox bills from its create, and an
// E2B open (create, the machine's preparation, the process list) takes seconds, well
// within it.
const sessionOpenCharge = 2 * time.Minute

// sessionClaimWindow is how long a session that never suspends (idle timeout 0) waits
// for a request naming it before the daemon closes it as unclaimed; a session that
// suspends waits its idle timeout. It is SANDBOX_SESSION_IDLE's default, the time the
// daemon already gives an unused session before it stops paying for it, read from the
// settings table rather than typed here a second time (finding release-43). A variable
// for tests.
var sessionClaimWindow, _ = settings.SessionIdle.Get(settings.Unset) // unset: the default, which parses

// sessionOrphanCloseBudget bounds closing a session opened for a caller that gave up:
// nobody waits for that close, but its handler, slot and place do, so it gets the
// suspend's bound, which covers a provider's stop.
var sessionOrphanCloseBudget = sessionSuspendBudget

// sessionEntry is one session in the registry. calls, last and the slot change only
// with turn held, so the chain numbers calls in the order they executed.
type sessionEntry struct {
	id            string // the capability; never logged or recorded
	fingerprint   string
	principal     string
	authenticated bool // dev-mode sessions cannot be acquired through a public locator
	minimum       sandbox.IsolationClass
	provider      string
	isolation     sandbox.IsolationClass
	expires       time.Time
	owner         string // OpenSessionRequest.owner; never logged or recorded
	sess          sandbox.Session
	software      sandbox.Environments // identities captured when the session opened
	// qualification is the sentence the provider stated beside the tier at open, which
	// every call's answer and record state (an unanswered call's included).
	qualification string
	rule          sandbox.SoftwareRule
	idleTimeout   time.Duration
	turn          chan struct{} // one call at a time, in order
	waiting       chan struct{} // the one call (or close) allowed to wait for turn

	generation uint64 // protected by mu; ownership changes only under turn
	mu         sync.Mutex
	calls      uint64
	last       string
	// lastRecord is the record whose digest last is (answered or not), kept so an attach
	// from a checkpoint one call behind can return the call that ran (the explained gap,
	// sessions_attach.go); nil before the first call. Protected by mu.
	lastRecord *plimsollv1.RunRecord
	// keptAnswer is the answer of the call whose record lastRecord is, when the daemon
	// answered it and it fits keptCap, so an attach across its lost answer can return it;
	// nil otherwise. Dropped when the next call starts, at suspend, close and end. Memory
	// only: never logged, never written anywhere. Protected by mu.
	keptAnswer *plimsollv1.RunResponse
	// keptCap is the largest answer the session keeps (SessionConfig.KeptAnswerBytes), 0
	// when it keeps none (the open asked for keep_no_answer). Set at open.
	keptCap int
	// keptTotal is the daemon-wide bound on every session's kept answers together
	// (SessionConfig.KeptAnswersTotalBytes), and keptPool the count it bounds, shared
	// by every session of the daemon; keptSize is what this session's kept answer
	// holds of it. Set at open; keptSize protected by mu.
	keptTotal int64
	keptPool  *atomic.Int64
	keptSize  int64
	// repeatAfter is the streak at which this session's answers carry the repeat hint, 0
	// for a session without it (set at open, only when the operator enabled the hint and
	// the open asked). repeat is the streak state; memory only, gone with the entry.
	// Protected by mu.
	repeatAfter uint32
	repeat      repeatStreak
	release     func() // the held concurrency slot; nil while suspended or ended
	idle        *time.Timer
	idleDue     func() // a fired timer waiting for the current turn to finish
	// idleAt is when the idle timer last armed was set to fire.
	idleAt time.Time
	// idleGen numbers the idle timers: stopping one or arming the next moves it on, so
	// a timer that fired before it was stopped finds its number stale and does nothing.
	idleGen uint64
	ended   bool
	// replaced: the daemon is closing it for a newer session of its owner. It no
	// longer counts against any cap, and its calls are refused as replaced.
	replaced bool
	// claimed: a request naming the session reached the daemon from its principal, so
	// its client holds the ID. A session nobody claimed by its first idle timeout is
	// closed (unclaimed) rather than suspended: one whose open answer never reached its
	// client looks exactly like that, and nobody can use or close it.
	claimed   bool
	unclaimed bool
	// unpaid: the daemon is closing it because it could not be suspended and its caller's
	// paid allowance cannot cover another idle period. Like unclaimed, it stays set while
	// a failed close is tried again (closeOwn), so no call runs in the meantime.
	unpaid bool
	used   uint64        // the registry's clock at open and at the end of each call
	gone   chan struct{} // closed once the session has ended and given back its slot
	// paid charges the session's running time on a provider billed by the second
	// (spend.go); nil otherwise.
	paid *sessionMeter
}

// checkGeneration refuses an obsolete owner without ending the session. A zero
// generation never reaches it: refuseZeroGeneration refuses that request before
// the lookup. Callers check once before waiting for the turn, so a stale worker does
// not hold the session's one waiting place, and again under the turn, before any
// dispatch or close, since an attach may have moved ownership while they waited.
func (e *sessionEntry) checkGeneration(generation uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation != e.generation {
		return refuse(connect.CodeFailedPrecondition, sandbox.RefusalPermission, errors.New(textStaleOwner))
	}
	return nil
}

// checkHead refuses a call whose head is not the session's: the generation matched
// (checkGeneration), but the count or the last record digest differs, because a call ran
// whose answer the caller has not seen, or the caller counts calls that never ran. The
// refusal is marked not dispatched, reason request, and carries the daemon's head as a
// SessionHeadMismatch detail: only the current owner reaches it, and the head is what
// its own checkpoint would hold had every answer reached it. It moves nothing.
func (e *sessionEntry) checkHead(head *plimsollv1.SessionCheckpoint) error {
	e.mu.Lock()
	generation, calls, last := e.generation, e.calls, e.last
	e.mu.Unlock()
	if head.GetCalls() == calls && head.GetLastRecordSha256() == last {
		return nil
	}
	ce := refuse(connect.CodeFailedPrecondition, sandbox.RefusalRequest, errors.New(textCheckpointMismatch))
	if detail, derr := connect.NewErrorDetail(&plimsollv1.SessionHeadMismatch{
		Head: &plimsollv1.SessionCheckpoint{Generation: generation, Calls: calls, LastRecordSha256: last},
	}); derr == nil {
		ce.AddDetail(detail)
	}
	return ce
}

// endErr is the session's end as its calls and its close report it: replaced when
// the daemon took it for a newer session of its owner, unclaimed when it closed it
// because no request named it, whatever the provider says.
func (e *sessionEntry) endErr() error {
	e.mu.Lock()
	replaced, unclaimed, unpaid := e.replaced, e.unclaimed, e.unpaid
	e.mu.Unlock()
	err := e.sess.Err()
	// An end the provider reached by itself (an expiry between the choice and the
	// close, say) is that end; only the close the daemon made is its own end.
	if err == nil || sandbox.SessionEndReason(err) == sandbox.SessionClosed {
		switch {
		case replaced:
			return &sandbox.SessionEndedError{Reason: sandbox.SessionReplaced,
				Detail: "the daemon closed it to open a newer session for the same owner, which was at its cap", Public: true}
		case unclaimed:
			return &sandbox.SessionEndedError{Reason: sandbox.SessionUnclaimed,
				Detail: "no request named it before its first idle timeout, so the daemon closed it; nothing ran in it, so a new session loses nothing", Public: true}
		case unpaid:
			return &sandbox.SessionEndedError{Reason: sandbox.SessionClosed,
				Detail: "the daemon closed it: it could not be paused when idle, and this caller's paid allowance cannot cover another idle period", Public: true}
		}
	}
	return err
}

// keepLocked keeps resp as the session's answer when it fits the session's cap and the
// daemon's total still has room for it, taking its size from the total; otherwise the
// session keeps no answer. The total is reserved by compare and swap, so two sessions
// keeping at once cannot both take its last bytes. Called with mu held; any answer kept
// before is given back first.
func (e *sessionEntry) keepLocked(resp *plimsollv1.RunResponse) {
	e.dropKeptLocked()
	// A call that ended its own session (its disk budget filled, say) answers after watch
	// has marked the entry ended and dropped what it kept; keeping now would hold the answer
	// with nothing left to drop it, and its bytes would never go back to the daemon's total
	// (finding release-110).
	if e.ended {
		return
	}
	size := int64(proto.Size(resp))
	if e.keptCap <= 0 || size > int64(e.keptCap) || e.keptPool == nil {
		return
	}
	for {
		held := e.keptPool.Load()
		if held+size > e.keptTotal {
			return
		}
		if e.keptPool.CompareAndSwap(held, held+size) {
			break
		}
	}
	e.keptAnswer, e.keptSize = proto.Clone(resp).(*plimsollv1.RunResponse), size
}

// dropKeptLocked drops the session's kept answer, if any, and gives its bytes back to the
// daemon's total. Called with mu held.
func (e *sessionEntry) dropKeptLocked() {
	if e.keptAnswer != nil && e.keptPool != nil {
		e.keptPool.Add(-e.keptSize)
	}
	e.keptAnswer, e.keptSize = nil, 0
}

// claim records that a request naming the session reached the daemon.
func (e *sessionEntry) claim() {
	e.mu.Lock()
	e.claimed = true
	e.mu.Unlock()
}

type sessionRegistry struct {
	mu            sync.Mutex
	byID          map[string]*sessionEntry
	byFingerprint map[string]*sessionEntry
	opening       int            // reservations taken by opens still creating their sandbox
	openingBy     map[string]int // the same, by principal and by ownerKey
	clock         atomic.Uint64  // orders sessions by last use
	// kept is the bytes (proto size) of the answers every session keeps now, held
	// under SessionConfig.KeptAnswersTotalBytes by sessionEntry.keepLocked.
	kept atomic.Int64
}

// ownerKey names one owner of one principal: owners of different callers never meet.
func ownerKey(principal, owner string) string { return principal + "\x00" + owner }

// tick is the registry's clock, for least recently used.
func (r *sessionRegistry) tick() uint64 { return r.clock.Add(1) }

// reserve takes one of the session places for an open about to create its sandbox,
// counting the sessions that have not ended and the opens already under way, all
// under one lock: two opens at once cannot both see the last place free. add turns
// the reservation into the session; an open that fails gives it back with unreserve.
// A principal past MaxPerCaller (0 = no cap) is refused the same way, its own
// sessions and opens counted.
//
// An owner at MaxPerOwner (0 = no cap; "" = no owner, counted against none) does
// not refuse: its least recently used sessions with no call in progress are taken
// for the open, their turns held so no call starts on them, marked replaced so no
// cap counts them, and returned for the caller to close. Only when too few of them
// are idle is the open refused. A replaced session's place passes to the open, so
// the daemon-wide and per-caller caps cannot refuse an open that replaced one.
func (r *sessionRegistry) reserve(c SessionConfig, principal, owner string, evict bool) ([]*sessionEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var victims []*sessionEntry
	if owner != "" && c.MaxPerOwner > 0 {
		key := ownerKey(principal, owner)
		var held []*sessionEntry
		for _, e := range r.byID {
			e.mu.Lock()
			// A session the provider has ended is going anyway: it is no victim.
			if e.principal == principal && e.owner == owner && !e.ended && !e.replaced && e.sess.Err() == nil {
				held = append(held, e)
			}
			e.mu.Unlock()
		}
		need := len(held) + r.openingBy[key] + 1 - c.MaxPerOwner
		// A warm-only open closes nothing to make room: it may yet be refused for want
		// of a warm sandbox, and the session it closed would be gone for nothing.
		if need > 0 && !evict {
			return nil, refuseCapacity(sandbox.CapacityOwnerSessions,
				fmt.Errorf("%w: this owner has %d sessions open, the most one owner keeps, and a warm-only open closes none", sandbox.ErrAtCapacity, c.MaxPerOwner))
		}
		if need > 0 {
			sort.Slice(held, func(i, j int) bool { return held[i].lastUsed() < held[j].lastUsed() })
			for _, e := range held {
				if len(victims) == need {
					break
				}
				select {
				case e.turn <- struct{}{}: // idle: no call, close, or suspend in progress
					victims = append(victims, e)
				default:
				}
			}
			if len(victims) < need {
				for _, e := range victims {
					e.giveTurn()
				}
				return nil, refuseCapacity(sandbox.CapacityOwnerSessions,
					fmt.Errorf("%w: this owner has %d sessions open, the most one owner keeps, and none can be closed now (each is running a call, suspending, closing, or already taken by another open)", sandbox.ErrAtCapacity, c.MaxPerOwner))
			}
			for _, e := range victims {
				e.mu.Lock()
				e.replaced = true
				e.mu.Unlock()
			}
		}
	}
	var err error
	if r.openLocked("")+r.opening >= c.MaxSessions {
		err = refuseCapacity(sandbox.CapacitySessions,
			fmt.Errorf("%w: %d sessions are open, the most this daemon keeps", sandbox.ErrAtCapacity, c.MaxSessions))
	} else if c.MaxPerCaller > 0 && r.openLocked(principal)+r.openingBy[principal] >= c.MaxPerCaller {
		err = refuseCapacity(sandbox.CapacityCallerSessions,
			fmt.Errorf("%w: this caller has %d sessions open, the most one caller keeps", sandbox.ErrAtCapacity, c.MaxPerCaller))
	}
	if err != nil {
		// Unreachable once a session was replaced (its place passed to this open), but
		// a refusal must leave every session as it found it.
		for _, e := range victims {
			e.mu.Lock()
			e.replaced = false
			e.mu.Unlock()
			e.giveTurn()
		}
		return nil, err
	}
	r.opening++
	if r.openingBy == nil {
		r.openingBy = make(map[string]int)
	}
	r.openingBy[principal]++
	if owner != "" {
		r.openingBy[ownerKey(principal, owner)]++
	}
	return victims, nil
}

// restore gives sessions reserve took back to their owner, counted again and their
// turns released, for an open that will not replace them after all.
func (r *sessionRegistry) restore(victims []*sessionEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range victims {
		e.mu.Lock()
		e.replaced = false
		e.mu.Unlock()
		e.giveTurn()
	}
}

func (r *sessionRegistry) unreserve(principal, owner string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opening--
	r.doneOpeningLocked(principal, owner)
}

func (r *sessionRegistry) doneOpeningLocked(principal, owner string) {
	keys := []string{principal}
	if owner != "" {
		keys = append(keys, ownerKey(principal, owner))
	}
	for _, k := range keys {
		if r.openingBy[k]--; r.openingBy[k] <= 0 {
			delete(r.openingBy, k)
		}
	}
}

func (e *sessionEntry) lastUsed() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.used
}

// add registers an opened session in the place its open reserved.
func (r *sessionRegistry) add(e *sessionEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byID == nil {
		r.byID = make(map[string]*sessionEntry)
		r.byFingerprint = make(map[string]*sessionEntry)
	}
	r.byID[e.id] = e
	r.byFingerprint[e.fingerprint] = e
	r.opening--
	r.doneOpeningLocked(e.principal, e.owner)
}

func (r *sessionRegistry) remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.byID[id]; e != nil {
		delete(r.byFingerprint, e.fingerprint)
	}
	delete(r.byID, id)
}

// get returns the entry only to the principal that opened it. An unknown ID and
// another principal's ID are the same miss, so an ID's existence never leaks.
func (r *sessionRegistry) get(id, principal string) (*sessionEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.byID[id]
	if !ok || e.principal != principal {
		return nil, false
	}
	return e, true
}

// openLocked counts the sessions that have not ended and are not being replaced, of
// one principal or ("") all.
func (r *sessionRegistry) openLocked(principal string) int {
	n := 0
	for _, e := range r.byID {
		if principal != "" && e.principal != principal {
			continue
		}
		e.mu.Lock()
		if !e.ended && !e.replaced {
			n++
		}
		e.mu.Unlock()
	}
	return n
}

// errSessionNotFound is the answer for an unknown or a foreign session ID, the same for
// both. It carries a session end, so a client stops using the ID and opens a new session
// on its own: after a restart, which forgets every session, a conversation's next call
// otherwise found the same refusal until its idle close.
func errSessionNotFound() error {
	ce := refuse(connect.CodeNotFound, sandbox.RefusalRequest, errors.New("no such session for this caller"))
	if d, err := connect.NewErrorDetail(&plimsollv1.SessionEnded{Reason: plimsollv1.SessionEnd_SESSION_END_NOT_FOUND, Detail: "no such session for this caller"}); err == nil {
		ce.AddDetail(d)
	}
	return ce
}

// takeTurn waits for the session's turn, refusing at once, not dispatched, when
// another call already waits for it. A client makes one call at a time; without the
// bound, one caller could park any number of requests on its own session, each holding
// a handler and a connection. The returned function gives the turn back.
func (e *sessionEntry) takeTurn(ctx context.Context) (func(), error) {
	if ctx.Err() != nil {
		// A caller that has gone takes no turn, so it spends no rate token and takes
		// no slot for a session it will not use.
		return nil, busy(ctx)
	}
	select {
	case e.turn <- struct{}{}:
		return e.giveTurn, nil
	default:
	}
	select {
	case e.waiting <- struct{}{}:
	default:
		return nil, refuseCapacity(sandbox.CapacityQueue,
			errors.New("another call is already waiting for this session's turn"))
	}
	defer func() { <-e.waiting }()
	select {
	case e.turn <- struct{}{}:
		return e.giveTurn, nil
	case <-ctx.Done():
		return nil, busy(ctx)
	}
}

// giveTurn releases the session and retries an idle timer that fired during the
// operation. A handoff does not earn a fresh idle period. stopIdle invalidates the
// pending callback when a real call rearms its timer or the session ends.
func (e *sessionEntry) giveTurn() {
	e.mu.Lock()
	<-e.turn
	retry := e.idleDue
	e.idleDue = nil
	e.mu.Unlock()
	if retry != nil {
		go retry()
	}
}

// busy is the refusal of a call that gave up waiting for its session's turn: the
// session was busy with an earlier call, and nothing of this one ran.
func busy(ctx context.Context) error {
	return mapSandboxErr(sandbox.RefuseGaveUp(ctx))
}

// sessionProvider is the provider's sessions, when it has them and the operator
// enabled them.
func (s *SandboxService) sessionProvider() (sandbox.SessionProvider, bool) {
	sp, ok := s.Sandbox.(sandbox.SessionProvider)
	if !ok || !sp.SupportsSessions() || s.Sessions.MaxSessions <= 0 || s.Sessions.Lifetime <= 0 {
		return nil, false
	}
	return sp, true
}

// minSessionIdle is the shortest idle timeout a session that suspends gets: a request
// that asks for less is given this, and plimsolld refuses an operator's setting under
// the same second where it loads it. The timeout is how soon after a call the daemon
// asks the provider to suspend the session, and how soon after a suspend that failed
// with the session still alive it asks again (suspend); with a millisecond, nearly every
// call would be followed by a suspend and pay a resume, and a suspend that keeps failing
// would be asked of the provider up to a thousand times a second. It is also the least
// time a client has to name a session it opened before the daemon closes it as
// unclaimed. It does not pace a wait for a busy turn: a timer that fires while the
// session's turn is held is not armed again. It is kept and run once when the turn comes
// back (giveTurn), or dropped when what held the turn stopped the timer, as a call and a
// close do. (Until 2026-11-15 it was armed again for a whole idle timeout, which was the
// one reason this comment gave.) One second is a judgment, not a measurement. The value is
// declared once, in the settings registry, which plimsolld's check of the setting reads
// too.
const minSessionIdle = settings.SessionIdleFloor

// shorter is the operator's duration, or the request's when it asks for less.
func shorter(configured time.Duration, requestedMs uint32) time.Duration {
	if req := time.Duration(requestedMs) * time.Millisecond; req > 0 && req < configured {
		return req
	}
	return configured
}

// OpenSession opens a session for the calling principal.
func (s *SandboxService) OpenSession(ctx context.Context, req *connect.Request[plimsollv1.OpenSessionRequest]) (*connect.Response[plimsollv1.OpenSessionResponse], error) {
	m := req.Msg
	env, err := s.parseEnvelope(m.GetProtocol(), m.GetMinimumIsolation(), 0, m.GetTraceId(), m.GetSoftwareRule())
	if err != nil {
		return nil, err
	}
	sp, ok := s.sessionProvider()
	if !ok {
		return nil, refuse(connect.CodeUnimplemented, sandbox.RefusalUnsupported,
			fmt.Errorf("%w: this daemon has no sessions (the provider has none, or SANDBOX_MAX_SESSIONS is unset)", sandbox.ErrUnsupported))
	}
	qualification, err := s.qualification()
	if err != nil {
		return nil, err
	}
	if err := sandbox.CheckMinimumIsolation(s.Sandbox.IsolationClass(), env.minimum); err != nil {
		return nil, mapSandboxErr(err)
	}
	// Every call of a session runs where the provider says sessions run, which on
	// docker is not where a single snippet runs.
	software := sp.SessionEnvironments()
	if err := oneSoftwareIdentity(software); err != nil {
		return nil, mapSandboxErr(err)
	}
	if err := env.software.Check(software.JavaScript.SoftwareIdentity); err != nil {
		return nil, mapSandboxErr(err)
	}
	if err := env.software.Check(software.Project.SoftwareIdentity); err != nil {
		return nil, mapSandboxErr(err)
	}
	hint := make([]sandbox.Language, len(m.GetLanguages()))
	for i, l := range m.GetLanguages() {
		hint[i] = sandbox.Language(l)
	}
	languages, err := sandbox.SessionLanguages(hint, software.Project.Languages)
	if err != nil {
		return nil, mapSandboxErr(err)
	}
	owner := m.GetOwner()
	if _, bad := sanitizeTraceID(owner); bad {
		return nil, refuse(connect.CodeInvalidArgument, sandbox.RefusalRequest,
			fmt.Errorf("%w: owner must be 1 to 64 of A-Z, a-z, 0-9 and . _ : -", sandbox.ErrInvalidRequest))
	}
	// A warm-only open on a daemon that keeps no pool can only be refused: refused
	// here, before it takes a place.
	warmOnly := m.GetWarmOnly()
	if warmOnly && s.Sessions.Pool <= 0 {
		return nil, mapSandboxErr(sandbox.RefuseNoWarmSandbox())
	}
	principal := auditCaller(ctx)
	replaced, err := s.sessions.reserve(s.Sessions, principal, owner, !warmOnly)
	if err != nil {
		return nil, err
	}
	// The place reserve took goes back on every path that ends before the session is
	// added, once, here.
	placed := false
	defer func() {
		if !placed {
			s.sessions.unreserve(principal, owner)
		}
	}()
	lifetime := shorter(s.Sessions.Lifetime, m.GetLifetimeMs())
	idle := shorter(s.Sessions.IdleTimeout, m.GetIdleTimeoutMs())
	if idle > 0 && idle < minSessionIdle {
		idle = minSessionIdle
	}
	// On a provider billed by the second the open reserves its own time and the idle
	// time before the session's first suspend, before anything is made; a session that
	// never suspends would bill for its whole lifetime, so one needs an idle timeout.
	var paid *sessionMeter
	stopPaid := func() {}
	if teardown := s.meteredTeardown(); teardown > 0 {
		if idle <= 0 {
			s.sessions.restore(replaced)
			return nil, refuse(connect.CodeFailedPrecondition, sandbox.RefusalEnvironment,
				fmt.Errorf("%w: a session on a provider billed by the second needs an idle timeout, so it stops billing when idle", sandbox.ErrUnsupported))
		}
		p, _ := PrincipalFrom(ctx)
		paid = s.Spend.meter(principal, p.PaidSecondsPerDay)
		if err := paid.cover(sessionOpenCharge + idle + teardown); err != nil {
			s.sessions.restore(replaced)
			return nil, err
		}
		stopPaid = func() { paid.stop() }
	}
	release, err := s.admitOpen(ctx, principal, replaced)
	if err != nil {
		stopPaid()
		return nil, err
	}
	// A session closed before it is handed over is charged until its sandbox is gone:
	// the daemon closes it by itself (closeOwn: on a budget of its own, tried again when
	// it fails, its paid time held meanwhile), its slot comes back once its sandbox is
	// gone, and its meter settles then. why is the close's word for the log.
	abandon := func(sess sandbox.Session, why string) {
		s.closeOwn(ctx, sess, ownClose{why: why, caller: principal, paid: paid})
		go releaseOnDone(sess, release)
		if paid != nil {
			go func() {
				<-sess.Done()
				paid.end()
				s.oweLeak(principal, sess, "")
			}()
		}
	}
	started := time.Now()
	// A failed open's slot comes back once whatever sandbox it made is gone, which a
	// provider that deletes it off the result path holds past the return (HoldCapacity).
	// The RPC edge's ceiling, as runContext gives a run: an open the provider never
	// finishes must not hold a session place, a limiter slot and a paid reservation
	// until the client disconnects, which the server's write timeout does not do
	// (review, 2026-10-26).
	edgeCtx, cancelEdge := runContext(ctx, s.EdgeCeiling())
	defer cancelEdge()
	openCtx, openFailed := sandbox.WithCapacity(edgeCtx, release)
	// A failed open whose sandbox could not be deleted reports here until when it bills;
	// there is no session left to ask.
	openCtx, openLeaked := sandbox.WatchTeardownUntil(openCtx)
	sess, err := func() (sess sandbox.Session, err error) {
		// A provider that panics while opening is a failed open, so its place and its
		// slot come back below instead of staying taken until a restart. Unmarked: it may
		// have made a sandbox.
		defer func() {
			if r := recover(); r != nil {
				s.logger().LogAttrs(ctx, slog.LevelError, "session open panicked", slog.Any("panic", r))
				sess, err = nil, errors.New("the provider failed while opening the session")
			}
		}()
		return sp.OpenSession(openCtx, sandbox.SessionOptions{MinimumIsolation: env.minimum, Lifetime: lifetime, DiskBytes: s.Sessions.DiskBytes, Languages: languages, WarmOnly: warmOnly})
	}()
	if err != nil {
		openFailed()
		stopPaid()
		if gave, until := openLeaked(); gave && paid != nil {
			owed := s.Spend.owe(principal, until)
			s.logger().Warn("a failed session open left a sandbox its delete could not remove; charged until the provider's own lifetime for it ends",
				"caller", principal, "owed_seconds", owed)
		}
		attrs := []slog.Attr{
			slog.String("caller", auditCaller(ctx)),
			slog.String("sandbox", s.Sandbox.Name()),
			slog.Int64("duration_ms", time.Since(started).Milliseconds()),
			errAttr(err),
		}
		// A warm-only open that found no member is routine (its caller runs fresh), not a
		// failure.
		level, msg := slog.LevelError, "session open failed"
		if errors.Is(err, sandbox.ErrNoWarmSandbox) {
			level, msg = slog.LevelInfo, "session open refused: no warm sandbox waiting"
		}
		s.logger().LogAttrs(ctx, level, msg, append(attrs, traceAttrs(env.traceID)...)...)
		markRefusalLogged(ctx)
		return nil, mapSandboxErr(err)
	}
	// A caller that gave up while the sandbox opened never learns the session's ID,
	// so the session would hold its place until it expired.
	if ctx.Err() != nil {
		abandon(sess, "caller_gone")
		return nil, mapSandboxErr(sandbox.RefuseGaveUp(ctx))
	}
	software, why, err := checkOpened(sess, env)
	if err != nil {
		abandon(sess, why)
		s.logger().LogAttrs(ctx, slog.LevelWarn, "session open refused: the opened session does not meet the request",
			append([]slog.Attr{slog.String("caller", principal), slog.String("sandbox", s.Sandbox.Name()), slog.String("why", why),
				slog.String("isolation", sess.Isolation().String()), errAttr(err)}, traceAttrs(env.traceID)...)...)
		markRefusalLogged(ctx)
		return nil, mapSandboxErr(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		abandon(sess, "no_id")
		return nil, mapSandboxErr(err)
	}
	p, present := PrincipalFrom(ctx)
	e := &sessionEntry{
		authenticated: present && p.UserID != "",
		minimum:       sandbox.ParseIsolationClass(m.GetMinimumIsolation()),
		provider:      s.Sandbox.Name(),
		isolation:     sess.Isolation(),
		expires:       sess.ExpiresAt(),
		id:            hex.EncodeToString(id),
		generation:    1,
		principal:     principal,
		owner:         owner,
		used:          s.sessions.tick(),
		sess:          sess,
		software:      software,
		qualification: qualification,
		rule:          env.software,
		idleTimeout:   idle,
		turn:          make(chan struct{}, 1),
		waiting:       make(chan struct{}, 1),
		release:       release,
		gone:          make(chan struct{}),
		paid:          paid,
	}
	if !m.GetKeepNoAnswer() {
		e.keptCap = max(s.Sessions.KeptAnswerBytes, 0)
	}
	if m.GetRepeatHint() && s.Sessions.RepeatHint {
		e.repeatAfter = uint32(max(s.Sessions.RepeatHintN, 2))
	}
	e.keptTotal, e.keptPool = max(s.Sessions.KeptAnswersTotalBytes, 0), &s.sessions.kept
	e.fingerprint = record.SessionFingerprint(e.id)
	s.sessions.add(e)
	placed = true
	e.mu.Lock()
	e.armIdle(s)
	e.mu.Unlock()
	go s.watch(e)
	attrs := []slog.Attr{
		slog.String("caller", e.principal),
		slog.String("session", e.fingerprint),
		slog.String("sandbox", s.Sandbox.Name()),
		slog.String("isolation", sess.Isolation().String()),
		slog.Int64("lifetime_ms", lifetime.Milliseconds()),
		slog.Int64("idle_timeout_ms", idle.Milliseconds()),
		slog.Int64("duration_ms", time.Since(started).Milliseconds()),
	}
	if len(languages) > 0 {
		names := make([]string, len(languages))
		for i, l := range languages {
			names[i] = string(l)
		}
		attrs = append(attrs, slog.String("languages", strings.Join(names, ",")))
	}
	// A session whose open checked the listeners inside its machine: how many it could
	// not read (a count; the check's lines stay with the provider).
	if lc, ok := sess.(sandbox.ListenerCounter); ok {
		attrs = append(attrs, slog.Int("unread_listeners", lc.UnreadListeners()))
	}
	s.logger().LogAttrs(ctx, slog.LevelInfo, "session opened", append(attrs, traceAttrs(env.traceID)...)...)
	// Every call's answer and record state the qualification beside the tier, and an
	// unanswered call's record states it as the evidence the session stated here
	// (sessionInfo carries it, for an attach too).
	return connect.NewResponse(e.sessionInfo(1)), nil
}

// errSessionUnstatedTier refuses an opened session whose provider names no isolation
// tier for it (checkOpened).
var errSessionUnstatedTier = errors.New("the opened session names no isolation tier, so no record of its calls could be checked; the provider's fault")

// checkOpened checks what an open got against the request before the open answers, and
// returns the session's environments, which the entry, the answer and every call's
// record carry rather than what the provider stated before the open; why is the word an
// abandoned open's close is logged under.
//
// The rule again, against what the opened session runs: the provider can refresh its
// image during the open, so what it stated before may name an earlier one (review F10).
// The floor again, against the tier the session measured when it opened: the floor was
// checked before the open against the provider's stated tier, and the opened sandbox may
// sit below it (a pool member made earlier, a runtime that changed); without this check
// the open answered the weaker tier, every call was then refused below the floor, and
// the session held a place, a slot and paid time until it was closed (finding
// hunt-quality-4, 2026-11-20). Both refusals are not dispatched: an open carries no code
// of the caller's (OpenSessionRequest has no payload), so nothing but plimsoll's own
// programs has run in the session when either is made.
func checkOpened(sess sandbox.Session, env envelope) (sandbox.Environments, string, error) {
	// A session that names no tier is the provider's bug: every record of its calls, the
	// unanswered ones included, would name "unknown", which every official client refuses
	// (release-55). Nothing of the caller's has run, so the refusal is marked.
	if sess.Isolation().String() == sandbox.IsolationUnknown.String() {
		return sandbox.Environments{}, "no_tier", sandbox.NotDispatched(sandbox.RefusalEnvironment, errSessionUnstatedTier)
	}
	if err := sandbox.CheckMinimumIsolation(sess.Isolation(), env.minimum); err != nil {
		return sandbox.Environments{}, "below_floor", err
	}
	software := sess.Environments()
	err := oneSoftwareIdentity(software)
	if err == nil {
		err = env.software.Check(software.JavaScript.SoftwareIdentity)
	}
	if err == nil {
		err = env.software.Check(software.Project.SoftwareIdentity)
	}
	if err != nil {
		return sandbox.Environments{}, "software_rule", err
	}
	return software, "", nil
}

// oneSoftwareIdentity refuses a session whose snippets and projects would run different
// software. The open answer states one identity, the snippet one, and every client
// compares it with the record of a call that ended without an answer, which names the
// project identity for a project or cell call: with two, no client could accept such a
// record. Every session provider states one today; this makes that a rule rather than
// a coincidence. Nothing has run, so the refusal is not dispatched.
func oneSoftwareIdentity(software sandbox.Environments) error {
	if software.JavaScript.SoftwareIdentity == software.Project.SoftwareIdentity {
		return nil
	}
	return sandbox.NotDispatched(sandbox.RefusalEnvironment, fmt.Errorf("%w: the provider states two software identities for one session (one for snippets, one for projects and cells); a session's open answer states one", sandbox.ErrUnsupported))
}

// replace closes a session reserve took for a newer session of its owner, holding
// its turn (taken by reserve), and reports whether it held a concurrency slot, which
// comes back only once its sandbox is gone. Its later calls are refused as replaced.
func (s *SandboxService) replace(ctx context.Context, e *sessionEntry) (took bool) {
	e.mu.Lock()
	e.stopIdle()
	e.mu.Unlock()
	// One try, on its own budget (tryClose, which also takes a provider's panic as a
	// failed close): a failure gives the session back below rather than leave it half
	// replaced, so there is nothing to try again.
	err := s.tryClose(ctx, e.sess, sessionOrphanCloseBudget)
	if !closeTook(err, e.sess) {
		s.logger().Warn("replaced session close failed; it stays open", "session", e.fingerprint, "sandbox", s.Sandbox.Name(), "error", err.Error())
		s.sessions.restore([]*sessionEntry{e})
		e.mu.Lock()
		e.armIdle(s)
		e.mu.Unlock()
		return false
	}
	e.giveTurn()
	s.logger().LogAttrs(ctx, slog.LevelInfo, "session replaced",
		slog.String("caller", e.principal), slog.String("session", e.fingerprint))
	return true
}

// admitOpen admits an open, and only then closes the sessions reserve took for it
// (victims), so a refused open (its caller gone, its rate spent, no slot) closes
// nothing. The open's concurrency slot is the first victim's that holds one, taken
// over rather than freed and taken again, so a full daemon cannot refuse it, and the
// open then waits, within the request's bound, for that victim's sandbox to be gone,
// since the slot stands for its memory. A victim whose close fails stays open and
// counted, and the open is refused.
func (s *SandboxService) admitOpen(ctx context.Context, principal string, victims []*sessionEntry) (func(), error) {
	if ctx.Err() != nil {
		s.sessions.restore(victims)
		return nil, mapSandboxErr(sandbox.RefuseGaveUp(ctx))
	}
	if len(victims) == 0 {
		return s.limit(ctx)
	}
	var src *sessionEntry
	var release func()
	for i, v := range victims {
		v.mu.Lock()
		if v.release != nil {
			src, release, v.release = v, v.release, nil // watch will not give it back now
		}
		v.mu.Unlock()
		if src != nil {
			// Closed first, so a later victim's failed close finds it closed already.
			victims = append([]*sessionEntry{src}, append(victims[:i:i], victims[i+1:]...)...)
			break
		}
	}
	giveBack := func() {
		if src != nil {
			src.mu.Lock()
			src.release = release
			src.mu.Unlock()
		} else if release != nil {
			release()
		}
	}
	var err error
	if src != nil {
		if s.Limiter != nil {
			err = s.Limiter.Charge(principal, Runs) // the slot is taken over; the start still counts
		}
	} else {
		release, err = s.limit(ctx)
	}
	if err != nil {
		giveBack()
		s.sessions.restore(victims)
		return nil, err
	}
	for i, v := range victims {
		if !s.replace(ctx, v) {
			// v is open and counted again; the victims after it were not touched.
			s.sessions.restore(victims[i+1:])
			switch {
			case v == src:
				giveBack()
			case src != nil:
				go releaseOnDone(src.sess, release) // src, first, is closing: its slot comes back when it is gone
			default:
				release()
			}
			return nil, refuseCapacity(sandbox.CapacityOwnerSessions,
				fmt.Errorf("%w: the owner's least recently used session could not be closed to make room", sandbox.ErrAtCapacity))
		}
	}
	if src != nil {
		select {
		case <-src.sess.Done():
		case <-ctx.Done():
			go releaseOnDone(src.sess, release)
			return nil, mapSandboxErr(sandbox.RefuseGaveUp(ctx))
		}
	}
	return release, nil
}

// oweLeak charges a session's caller, after its end, for a sandbox the provider could
// not delete and that bills on until the provider's own lifetime for it ends
// (sandbox.BillsUntiler). label names the session in the log when it was handed over.
func (s *SandboxService) oweLeak(principal string, sess sandbox.Session, label string) {
	bu, ok := sess.(sandbox.BillsUntiler)
	if !ok {
		return
	}
	until := bu.BillsUntil()
	if until.IsZero() {
		return
	}
	if owed := s.Spend.owe(principal, until); owed > 0 {
		s.logger().Warn("a session's sandbox outlived its delete; charged until the provider's own lifetime for it ends",
			"session", label, "caller", principal, "owed_seconds", owed)
	}
}

// releaseOnDone gives back a closed session's slot once its sandbox is gone (Done).
func releaseOnDone(sess sandbox.Session, release func()) {
	<-sess.Done()
	release()
}

// watch waits for the session to end, however it ends, and gives back its slot.
// An entry that ended by itself stays collectable for tombstoneTTL.
func (s *SandboxService) watch(e *sessionEntry) {
	<-e.sess.Done()
	if e.paid != nil {
		// Done closes once the sandbox is deleted, so the charge covers the delete.
		s.logger().Info("session paid time", "session", e.fingerprint, "paid_seconds", e.paid.end())
		s.oweLeak(e.principal, e.sess, e.fingerprint)
	}
	e.mu.Lock()
	e.ended = true
	e.dropKeptLocked()
	e.stopIdle()
	if e.release != nil {
		e.release()
		e.release = nil
	}
	e.mu.Unlock()
	close(e.gone)
	time.AfterFunc(tombstoneTTL, func() { s.sessions.remove(e.id) })
}

// stopIdle stops the idle timer and makes any callback of it already fired stale;
// e.mu is held. Stop alone cannot recall a callback that has fired and not yet run.
func (e *sessionEntry) stopIdle() {
	if e.idle != nil {
		e.idle.Stop()
	}
	e.idleGen++
	e.idleDue = nil
}

// idleWait is how long the idle timer waits: the idle timeout, or, for a session that
// never suspends, sessionClaimWindow until a request names it; 0 = no timer. e.mu is
// held.
func (e *sessionEntry) idleWait() time.Duration {
	if e.idleTimeout <= 0 && !e.claimed {
		return sessionClaimWindow
	}
	return e.idleTimeout
}

// armIdle starts the idle timer for a full idle period from now; e.mu is held.
func (e *sessionEntry) armIdle(s *SandboxService) {
	e.armIdleAt(s, time.Now().Add(e.idleWait()))
}

// armIdleAt starts the idle timer to fire at at, at once when at has passed; e.mu is
// held.
func (e *sessionEntry) armIdleAt(s *SandboxService, at time.Time) {
	// A session the daemon is closing by itself has no idle timer: its close is tried
	// again by closeOwn.
	if e.idleWait() <= 0 || e.ended || e.replaced || e.unclaimed || e.unpaid {
		return
	}
	e.stopIdle()
	gen := e.idleGen
	e.idleAt = at
	e.idle = time.AfterFunc(max(time.Until(at), 0), func() { s.suspend(e, gen) })
}

// suspend suspends an idle session and gives back its slot, unless a call has
// taken the turn in the meantime. A session whose suspended sandbox still holds its
// memory (a paused container) keeps its slot: the slot is its share of the host's
// memory budget, and that memory is still in use. A session no request has named is
// closed instead (closeUnclaimed).
func (s *SandboxService) suspend(e *sessionEntry, gen uint64) {
	select {
	case e.turn <- struct{}{}:
	default:
		// Preserve the original idle deadline. Retrying on turn release avoids
		// extending idle time for attaches and avoids spinning during a long call.
		e.mu.Lock()
		if gen == e.idleGen {
			retry := func() { s.suspend(e, gen) }
			if len(e.turn) == 0 {
				go retry() // the holder released before this callback took mu
			} else {
				e.idleDue = retry
			}
		}
		e.mu.Unlock()
		return
	}
	defer e.giveTurn()
	e.mu.Lock()
	// A timer that fired, then waited while a call took the turn, ran and armed a fresh
	// one, is stale: the session was used since, and suspending it now would end the
	// interpreters (on e2b) of a call that just finished (round-3 review).
	if gen != e.idleGen || e.ended || e.sess.Err() != nil {
		e.mu.Unlock()
		return
	}
	// An idle session keeps no answer, whether or not it suspends below, so no answer
	// outlives the idle timeout.
	e.dropKeptLocked()
	if !e.claimed {
		e.unclaimed = true
		e.mu.Unlock()
		s.closeUnclaimed(e)
		return
	}
	// Suspended already, or a session that never suspends.
	if e.release == nil || e.idleTimeout <= 0 {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), sessionSuspendBudget)
	defer cancel()
	holdsMemory, err := func() (holds bool, err error) {
		// This runs on a timer's goroutine, where a panic would end the daemon: a
		// provider that panics while suspending has failed to suspend.
		defer func() {
			if r := recover(); r != nil {
				holds, err = false, fmt.Errorf("the provider panicked while suspending: %v", r)
			}
		}()
		return e.sess.Suspend(ctx)
	}()
	if err != nil {
		if e.sess.Err() == nil {
			// The session goes on (the suspend gave up waiting for a turn its recovery
			// held): try again after another idle period, or an abandoned session would
			// keep its slot for its whole lifetime. A failure the session cannot survive
			// ends it, so this cannot repeat faster than the idle timeout.
			s.logger().Warn("session suspend failed", "session", e.fingerprint, "error", err.Error())
			// Still running and still billing: another idle period is reserved, or, when
			// the allowance cannot cover it, the session is closed rather than run unpaid,
			// on a budget of its own: a pause that hung for its whole budget has spent ctx.
			// A close that fails is tried again and its time held (closeOwn), and the log
			// says closed only of a close that took.
			if e.paid != nil {
				if perr := e.paid.cover(e.idleTimeout + s.meteredTeardown()); perr != nil {
					e.mu.Lock()
					e.unpaid = true
					e.mu.Unlock()
					if s.closeOwn(context.Background(), e.sess, e.ownClose("unpaid")) {
						s.logger().Warn("session closed: it could not be suspended and its paid allowance cannot cover another idle period",
							"session", e.fingerprint, "error", perr.Error())
					}
					return
				}
			}
			e.mu.Lock()
			e.armIdle(s)
			e.mu.Unlock()
		}
		return
	}
	if e.paid != nil {
		// A suspended sandbox of a provider billed by the second no longer bills.
		e.paid.stop()
	}
	if !holdsMemory {
		e.mu.Lock()
		if e.release != nil {
			e.release()
			e.release = nil
		}
		e.mu.Unlock()
	}
	s.logger().Info("session suspended", "session", e.fingerprint, "idle_ms", e.idleTimeout.Milliseconds(), "holds_memory", holdsMemory)
}

// closeUnclaimed closes a session no request named by its first idle timeout, holding
// its turn, with e.unclaimed set. Its client either never got the answer to its open (a
// dropped connection, an answer the client refused as not bound to its request, a client
// that crashed after sending), and then nobody can use or close it, or opened it ahead of
// calls that have not come; the daemon cannot tell which. Kept, it would hold its place,
// and until a suspend its slot and any paid time, for its whole lifetime; nothing ran in
// it, so closing it loses nothing. A close that fails without ending the session is
// tried again, and its paid time held, by closeOwn; the session stays unclaimed
// meanwhile, so a request naming it is answered as one naming a closed unclaimed session
// is, whether or not the provider's close has taken yet. (Before 2026-11-20 a failed
// close made it claimable again and armed another idle period, while its paid time,
// when the allowance could not cover that period, ran unmetered.)
func (s *SandboxService) closeUnclaimed(e *sessionEntry) {
	if !s.closeOwn(context.Background(), e.sess, e.ownClose("unclaimed")) {
		return
	}
	e.mu.Lock()
	wait := e.idleWait()
	e.mu.Unlock()
	s.logger().Info("session closed unclaimed: no request named it before its first idle timeout (its open's answer was lost, or it was opened ahead of calls that did not come)",
		"caller", e.principal, "session", e.fingerprint, "waited_ms", wait.Milliseconds())
}

// SessionRun runs one call in the caller's session.
func (s *SandboxService) SessionRun(ctx context.Context, req *connect.Request[plimsollv1.SessionRunRequest]) (*connect.Response[plimsollv1.SessionRunResponse], error) {
	received := time.Now()
	m := req.Msg
	env, err := s.parseEnvelope(m.GetProtocol(), m.GetMinimumIsolation(), m.GetTimeoutMs(), m.GetTraceId(), m.GetSoftwareRule())
	if err != nil {
		return nil, err
	}
	head := m.GetHead()
	if err := checkHeadForm(head); err != nil {
		return nil, err
	}
	e, ok := s.sessions.get(m.GetSessionId(), auditCaller(ctx))
	if !ok {
		return nil, errSessionNotFound()
	}
	if err := e.checkGeneration(head.GetGeneration()); err != nil {
		return nil, err
	}
	// Any call naming the session claims it, one refused below included: its client
	// holds the ID.
	e.claim()
	var k kind
	switch p := m.GetPayload().(type) {
	case *plimsollv1.SessionRunRequest_Javascript:
		k = &javascriptKind{p: p.Javascript}
	case *plimsollv1.SessionRunRequest_Project:
		k = &projectKind{p: p.Project}
	case *plimsollv1.SessionRunRequest_Cell:
		k = &cellKind{p: p.Cell}
	case *plimsollv1.SessionRunRequest_Files:
		// A session whose provider carries no file calls, or none in the call's scope,
		// refuses one before anything is dispatched, whatever the client believed
		// (OpenSessionResponse.file_scopes).
		fr, ok := e.sess.(sandbox.FileRunner)
		if !ok {
			return nil, refuse(connect.CodeUnimplemented, sandbox.RefusalUnsupported,
				fmt.Errorf("%w: provider %s's sessions carry no file calls", sandbox.ErrUnsupported, s.Sandbox.Name()))
		}
		if err := sandbox.CheckFilesScope(sandbox.FilesScope(p.Files.GetScope()), fr.FileScopes(), s.Sandbox.Name()); err != nil {
			return nil, refuse(connect.CodeUnimplemented, sandbox.RefusalUnsupported, err)
		}
		k = &filesKind{p: p.Files}
	default:
		return nil, refuse(connect.CodeInvalidArgument, sandbox.RefusalRequest, errors.New("payload must be exactly one of javascript, project, cell or files"))
	}
	// The request must explicitly preserve the open's floor in its signed digest,
	// even if the daemon also supplies a floor of its own.
	requested, err := parseMinimumIsolation(m.GetMinimumIsolation())
	if err != nil || requested < e.minimum {
		return nil, refuse(connect.CodeInvalidArgument, sandbox.RefusalRequest,
			errors.New("session call omitted or weakened the isolation floor established at open"))
	}
	// The open's rule cannot be silently dropped by a raw session caller. The
	// request must carry the effective rule so its digest and record bind it.
	effective, err := sandbox.MergeSoftwareRules(e.rule, env.software)
	if err != nil {
		return nil, mapSandboxErr(err)
	}
	if effective.ID() != env.software.ID() {
		return nil, refuse(connect.CodeInvalidArgument, sandbox.RefusalRequest,
			fmt.Errorf("%w: session call omitted the software rule established at open", sandbox.ErrInvalidRequest))
	}
	callTimeout := reservation(env.timeout, k.environment(target{software: e.software}).MaxTimeout, s.EdgeCeiling(), 0)
	t := target{
		qualification: e.qualification,
		provider:      s.Sandbox.Name(),
		tier:          e.sess.Isolation(),
		admit:         func(ctx context.Context) (func(), error) { return s.admitCall(ctx, e, callTimeout) },
		js:            e.sess.RunJavaScript,
		project:       e.sess.RunProject,
		cell:          e.sess.RunCell,
		files:         sessionFiles(e.sess),
		software:      e.software,
		session:       true,
		// The session, for a line written before the call has a number (a ship-scan
		// find); the call's own number joins it once it has its turn.
		attrs: []slog.Attr{slog.String("session", e.fingerprint)},
	}
	// Checked before the turn: a call that can never run is refused as what it is, at
	// once, not after waiting behind the call in progress (and never as busy, which
	// invites a retry).
	ctx, err = s.check(ctx, env, k, t)
	if err != nil {
		return nil, err
	}
	// One call at a time, in arrival order, so the chain numbers calls as they ran.
	give, err := e.takeTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer give()
	if ctx.Err() != nil {
		return nil, busy(ctx)
	}
	if err := e.checkGeneration(head.GetGeneration()); err != nil {
		return nil, err
	}
	if err := e.endErr(); err != nil {
		return nil, refuseEnded(err)
	}
	// The head, compared under the turn, so no call that ran while this one waited can
	// slip between the comparison and the dispatch. A mismatch does not move the head,
	// does not count as use, and leaves the kept answer for an attach across its gap.
	if err := e.checkHead(head); err != nil {
		return nil, err
	}
	e.mu.Lock()
	idleAt := e.idleAt
	e.stopIdle()
	e.dropKeptLocked() // the next call has started
	e.mu.Unlock()
	// refused: nothing of this call ran. Such a call does not count as use, so the
	// session suspends when it would have without it: a fresh idle period after a
	// refusal let a caller keep a session billed by the second running past its
	// allowance by sending calls the allowance refuses (round-7 review, 2026-10-08).
	refused := false
	defer func() {
		e.mu.Lock()
		if refused && !idleAt.IsZero() {
			e.armIdleAt(s, idleAt)
		} else {
			e.armIdle(s)
			e.used = s.sessions.tick()
		}
		e.mu.Unlock()
	}()

	e.mu.Lock()
	seq := e.calls + 1
	e.mu.Unlock()
	t.attrs = []slog.Attr{slog.String("session", e.fingerprint), slog.Uint64("session_call", seq)}
	// A provider that panics may already have run the call: run's guarded dispatch
	// recovers it as an unmarked error, so the call is chained as unanswered below like
	// any other that may have run.
	resp, err := s.run(ctx, env, k, t)
	if fk, ok := k.(*filesKind); ok {
		s.fileCalls.observe(fk, err)
	}
	if err != nil {
		// The mark as the client reads it: an admission refusal (the caller's rate, no
		// slot) is marked by refuse, on the wire only.
		if _, marked := notDispatchedOf(err); marked {
			refused = true
			return nil, err // nothing ran, so the chain does not count it
		}
		return nil, s.unanswered(ctx, e, m, env, seq, received, err)
	}
	e.mu.Lock()
	link := sandbox.RunRecord{Session: e.fingerprint, Sequence: seq, PreviousSHA256: e.last}
	e.mu.Unlock()
	resp.Record = s.runRecord(record.SessionRunRequestDigest(m), resp, received, time.Now(), link, env.software, recordPolicy(k, e.software.Policy))
	// A call that ended its session has set the session's error by the time it answers,
	// whether or not watch has run yet; its answer is not kept (finding release-110).
	endedByCall := e.sess.Err() != nil
	e.mu.Lock()
	e.calls, e.last = seq, resp.Record.GetRecordSha256()
	e.lastRecord = proto.Clone(resp.Record).(*plimsollv1.RunRecord)
	var hint *plimsollv1.RepeatHint
	if e.repeatAfter > 0 {
		hint = e.repeat.observe(repeatable(k), record.SessionRunRequestDigest(m), resp.Record.GetResultSha256(), e.repeatAfter)
	}
	// Kept only when it fits: above the cap, or past the daemon's total, the record
	// alone says what happened.
	if !endedByCall {
		e.keepLocked(resp)
	}
	e.mu.Unlock()
	if hint != nil {
		// Counts and the call's kind only: the digests stay on the answer.
		s.repeatHints.observe(k.op())
		s.logger().LogAttrs(ctx, slog.LevelInfo, "session repeat hint", append([]slog.Attr{
			slog.String("caller", e.principal), slog.String("session", e.fingerprint), slog.String("op", k.op()),
			slog.Uint64("count", uint64(hint.GetCount())), slog.Uint64("after", uint64(hint.GetAfter()))}, traceAttrs(env.traceID)...)...)
	}
	out := &plimsollv1.SessionRunResponse{Run: resp, RepeatHint: hint}
	// Err, not Done: Done waits for the sandbox's delete, and a call that ended the
	// session must say so in its own answer.
	var se *sandbox.SessionEndedError
	if errors.As(e.endErr(), &se) {
		out.Ended, out.EndDetail = wireenum.SessionEndToWire(se.Reason), wireString(publicEndDetail(se))
	}
	return connect.NewResponse(out), nil
}

// admitCall is a session call's admission: a slot first when the session is
// suspended (a capacity refusal there ran nothing and is safe to retry), then, on a
// provider billed by the second, its paid time (the call's timeout, the idle time
// after it, the teardown), then one token of the caller's rate of session calls
// (SANDBOX_SESSION_CALLS_PER_MIN, never its rate of starts), unless the ship scan
// charged it already. The slot stays held until the session is suspended again or
// ends.
func (s *SandboxService) admitCall(ctx context.Context, e *sessionEntry, timeout time.Duration) (func(), error) {
	took := false
	giveBack := func() {
		if took {
			// The call is refused and the session was not resumed, so the slot this
			// call took goes back now, not at the next idle suspend. The release is
			// idempotent, so a concurrent end (watch) releasing it too is harmless.
			e.mu.Lock()
			if e.release != nil {
				e.release()
				e.release = nil
			}
			e.mu.Unlock()
		}
	}
	if s.Limiter != nil {
		e.mu.Lock()
		suspended := e.release == nil
		e.mu.Unlock()
		if suspended {
			rel, err := s.Limiter.Hold(e.principal)
			if err != nil {
				return nil, err
			}
			e.mu.Lock()
			if e.release == nil && !e.ended {
				e.release, took = rel, true
			} else {
				rel()
			}
			e.mu.Unlock()
		}
	}
	resuming := false
	if e.paid != nil {
		resuming = !e.paid.running()
		if err := e.paid.cover(timeout + e.idleTimeout + s.meteredTeardown()); err != nil {
			giveBack()
			return nil, err
		}
	}
	if s.Limiter != nil && !shipScanFrom(ctx).rateCharged() {
		if err := s.Limiter.Charge(e.principal, SessionCalls); err != nil {
			giveBack()
			if resuming {
				e.paid.stop() // the session stays suspended: nothing ran, nothing bills
			}
			return nil, err
		}
	}
	return func() {}, nil
}

// meteredTeardown is the provider's BillingTeardown when it bills by the second and the
// daemon charges paid time (Spend); 0 otherwise.
func (s *SandboxService) meteredTeardown() time.Duration {
	if s.Spend == nil {
		return 0
	}
	return sandbox.MeteredTeardown(s.Sandbox)
}

// CloseSession ends the caller's session, or collects one that ended by itself, and
// states its chain's length and last record.
func (s *SandboxService) CloseSession(ctx context.Context, req *connect.Request[plimsollv1.CloseSessionRequest]) (*connect.Response[plimsollv1.CloseSessionResponse], error) {
	if err := checkProtocol(req.Msg.GetProtocol()); err != nil {
		return nil, err
	}
	if req.Msg.GetGeneration() == 0 {
		return nil, refuseZeroGeneration()
	}
	e, ok := s.sessions.get(req.Msg.GetSessionId(), auditCaller(ctx))
	if !ok {
		return nil, errSessionNotFound()
	}
	if err := e.checkGeneration(req.Msg.GetGeneration()); err != nil {
		return nil, err
	}
	// Wait for a call in flight, so the count covers it.
	give, err := e.takeTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer give()
	if ctx.Err() != nil {
		return nil, busy(ctx)
	}
	if err := e.checkGeneration(req.Msg.GetGeneration()); err != nil {
		return nil, err
	}
	e.claim()
	e.mu.Lock()
	e.stopIdle()
	e.dropKeptLocked()
	e.mu.Unlock()
	// The RPC edge's ceiling bounds a close as it bounds an open (review, 2026-10-26).
	closeCtx, cancelClose := runContext(ctx, s.EdgeCeiling())
	defer cancelClose()
	_ = e.sess.Close(closeCtx)
	// Close starts the end and Done says the sandbox is gone, which takes the
	// provider's delete. The wait is bounded by the caller and by the ceiling: a
	// provider slow to finish must not hold the session's turn past it. The entry stays
	// until Done, so closing again collects the count. Unmarked, because the close has
	// begun.
	select {
	case <-e.sess.Done():
	case <-closeCtx.Done():
		return nil, mapSandboxErr(fmt.Errorf("the session is still ending; close it again to collect its count: %w", closeCtx.Err()))
	}
	s.sessions.remove(e.id)
	end := sandbox.SessionClosed
	var se *sandbox.SessionEndedError
	if errors.As(e.endErr(), &se) {
		end = se.Reason
	}
	e.mu.Lock()
	calls, last := e.calls, e.last
	e.mu.Unlock()
	s.logger().LogAttrs(ctx, slog.LevelInfo, "session closed",
		slog.String("caller", e.principal),
		slog.String("session", e.fingerprint),
		slog.Uint64("calls", calls),
		slog.String("end", end.String()),
	)
	return connect.NewResponse(&plimsollv1.CloseSessionResponse{
		Session:          e.fingerprint,
		Calls:            calls,
		LastRecordSha256: last,
		Ended:            wireenum.SessionEndToWire(end),
	}), nil
}

// refuseEnded is the refusal of a call on an ended session: FailedPrecondition,
// marked not dispatched, with the end as a SessionEnded detail.
func refuseEnded(end error) error {
	return mapSandboxErr(sandbox.RefuseEndedSession(end))
}

// unanswered chains the record of a session call that may have run but ended in err
// (an error without a not-dispatched mark) and returns err carrying it as an
// UnansweredCall detail. Without it the next call would chain cleanly, the close count
// would match the caller's, and a verified chain could hide a call that ran. The
// record's evidence is what the session stated at open (its policy included, as every
// answered call of the session states it), since there is no response to read it
// from, and its error code is plimsoll's own word for err, never err's text.
func (s *SandboxService) unanswered(ctx context.Context, e *sessionEntry, m *plimsollv1.SessionRunRequest, env envelope, seq uint64, received time.Time, err error) error {
	payload := e.software.Project
	if m.GetJavascript() != nil {
		payload = e.software.JavaScript
	}
	ce, ok := err.(*connect.Error)
	if !ok {
		errors.As(mapSandboxErr(err), &ce) // unmarked, as err is
	}
	e.mu.Lock()
	rec := record.StampUnanswered(sandbox.RunRecord{
		RequestSHA256:          record.SessionRunRequestDigest(m),
		Provider:               s.Sandbox.Name(),
		Isolation:              e.sess.Isolation().String(),
		IsolationQualification: e.qualification,
		DaemonVersion:          daemonVersion(),
		Environment:            payload.Identity,
		SoftwareIdentity:       payload.SoftwareIdentity,
		SoftwareRuleID:         env.software.ID(),
		Policy:                 e.software.Policy,
		Started:                received,
		Ended:                  recordEnd(received, time.Now()),
		Session:                e.fingerprint,
		Sequence:               seq,
		PreviousSHA256:         e.last,
	}, ce.Code().String())
	e.calls, e.last = seq, rec.GetRecordSha256()
	e.repeat.reset()
	e.lastRecord = proto.Clone(rec).(*plimsollv1.RunRecord)
	e.mu.Unlock()
	if detail, derr := connect.NewErrorDetail(&plimsollv1.UnansweredCall{Record: rec}); derr == nil {
		ce.AddDetail(detail)
	}
	s.logger().LogAttrs(ctx, slog.LevelWarn, "session call unanswered",
		slog.String("caller", auditCaller(ctx)), slog.String("session", e.fingerprint),
		slog.Uint64("session_call", seq), slog.String("session_call_unanswered", ce.Code().String()))
	return ce
}
