package rpc

import (
	"slices"
	"sync"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
)

// repeatStreak counts the consecutive answered calls of one session that share a request
// digest and a result digest, for the repeat hint (SANDBOX_SESSION_REPEAT_HINT). Two
// strings and a count, memory only, freed with the session entry; it holds digests, never
// code or output. The caller holds the entry's mu.
type repeatStreak struct {
	request, result string
	count           uint32
}

// reset breaks the streak: a call that may have run without an answer, or one that does
// not count as a repeat.
func (r *repeatStreak) reset() { *r = repeatStreak{} }

// observe records one answered call and returns the hint when the streak has reached
// after, nil before that. It runs after the call's answer is final and changes nothing
// of it. A call that is not repeatable, or has no result digest, breaks the streak.
func (r *repeatStreak) observe(repeatable bool, request, result string, after uint32) *plimsollv1.RepeatHint {
	if !repeatable || request == "" || result == "" {
		r.reset()
		return nil
	}
	if r.count > 0 && r.request == request && r.result == result {
		r.count++
	} else {
		*r = repeatStreak{request: request, result: result, count: 1}
	}
	if r.count < after {
		return nil
	}
	return &plimsollv1.RepeatHint{Count: r.count, After: after, RequestSha256: request, ResultSha256: result}
}

// repeatable says whether an identical call with an identical result is evidence of a
// repeat: every kind but a file call that changes the sandbox (an identical write, make
// directory, remove or rename proves nothing about a loop).
func repeatable(k kind) bool {
	fk, ok := k.(*filesKind)
	if !ok {
		return true
	}
	switch fk.p.GetOp().(type) {
	case *plimsollv1.FilesRun_Write, *plimsollv1.FilesRun_MakeDir, *plimsollv1.FilesRun_Remove, *plimsollv1.FilesRun_Rename:
		return false
	}
	return true
}

// repeatHintStats counts the answers that carried the repeat hint, by the call's kind
// (kind.op(): a closed set of words), for /metrics. Counts only: no digest, session or
// caller reaches it. The zero value is ready to use.
type repeatHintStats struct {
	mu     sync.Mutex
	counts map[string]int64
}

func (st *repeatHintStats) observe(op string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.counts == nil {
		st.counts = map[string]int64{}
	}
	st.counts[op]++
}

// RepeatHintCounts is the answers that carried the repeat hint so far, by call kind, in a
// stable order.
func (s *SandboxService) RepeatHintCounts() ([]string, []int64) {
	s.repeatHints.mu.Lock()
	defer s.repeatHints.mu.Unlock()
	kinds := make([]string, 0, len(s.repeatHints.counts))
	for k := range s.repeatHints.counts {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	counts := make([]int64, len(kinds))
	for i, k := range kinds {
		counts[i] = s.repeatHints.counts[k]
	}
	return kinds, counts
}
