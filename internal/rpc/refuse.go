package rpc

import (
	"errors"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	plimsollv1 "github.com/plimsollmark/plimsoll/gen/go/plimsoll/v1"
	"github.com/plimsollmark/plimsoll/internal/wireenum"
	"github.com/plimsollmark/plimsoll/sandbox"
)

// refuse builds the Connect error for a refusal raised before any code was
// dispatched and attaches the NotDispatched detail saying so. Every handler-side
// refusal goes through it; an error built any other way carries no detail and
// reads as "may have run", which is the safe default for a site that forgets.
//
// A capacity refusal goes through refuseCapacity instead, which states the limit that
// shed it; TestEveryCapacityRefusalStatesItsLimit fails a refuse call with
// sandbox.RefusalCapacity.
func refuse(code connect.Code, reason sandbox.Refusal, err error) *connect.Error {
	return withNotDispatched(connect.NewError(code, err), reason, sandbox.CapacityUnstated)
}

// refuseCapacity is refuse for a capacity refusal (ResourceExhausted, reason capacity),
// stating which limit shed it, so a client can tell a limit a close of its own sessions
// frees from one no close cures without reading the text (finding release-115).
func refuseCapacity(limit sandbox.CapacityLimit, err error) *connect.Error {
	return withNotDispatched(connect.NewError(connect.CodeResourceExhausted, err), sandbox.RefusalCapacity, limit)
}

// refuseRate is refuseCapacity for a spent rate (limit rate), which also states wait, the
// time until the caller's next token, as gRPC and Connect say it: a google.rpc.RetryInfo
// error detail beside the mark, and the HTTP header Retry-After in whole seconds, rounded
// up, for a tool that reads only HTTP (queue item 26). Only a rate knows when a place
// comes back, so no other refusal states one. The wait is a duration of the limiter's
// own, nothing of the request's.
func refuseRate(wait time.Duration, err error) *connect.Error {
	ce := refuseCapacity(sandbox.CapacityRate, err)
	if detail, derr := connect.NewErrorDetail(retryInfo(wait)); derr == nil {
		ce.AddDetail(detail)
	}
	ce.Meta().Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
	return ce
}

// retryInfoType is google.rpc.RetryInfo's type URL (google/rpc/error_details.proto).
const retryInfoType = "type.googleapis.com/google.rpc.RetryInfo"

// retryInfo is a google.rpc.RetryInfo{retry_delay: wait} as an Any, encoded here rather
// than through the generated errdetails package: that package is a module plimsoll does
// not depend on (google.golang.org/genproto/googleapis/rpc), and a copy generated here
// would register google.rpc.RetryInfo in the global protobuf registry, which panics at
// start in a program that also links genproto. The bytes are field 1 (retry_delay), length
// delimited, holding a google.protobuf.Duration, as errdetails writes them;
// TestARateRefusalStatesTheWaitUntilAToken decodes them with protobuf's own Duration.
func retryInfo(wait time.Duration) *anypb.Any {
	d, err := proto.Marshal(durationpb.New(wait))
	if err != nil { // a Duration always encodes; nothing is stated if it ever did not
		d = nil
	}
	b := protowire.AppendTag(nil, 1, protowire.BytesType)
	b = protowire.AppendBytes(b, d)
	return &anypb.Any{TypeUrl: retryInfoType, Value: b}
}

// withNotDispatched adds the mark, and on a capacity refusal its limit (unspecified on
// every other reason).
func withNotDispatched(ce *connect.Error, reason sandbox.Refusal, limit sandbox.CapacityLimit) *connect.Error {
	nd := &plimsollv1.NotDispatched{Reason: wireenum.RefusalToWire(reason)}
	if reason == sandbox.RefusalCapacity {
		nd.Limit = wireenum.CapacityLimitToWire(limit)
	}
	detail, derr := connect.NewErrorDetail(nd)
	if derr == nil {
		ce.AddDetail(detail)
	}
	return ce
}

// notDispatchedOf reads the not-dispatched mark off an error the handler returns, as
// a client reads it: from the error detail, which refuse and mapSandboxErr both add.
// sandbox.NotDispatchedReason does not see a mark refuse made, since refuse marks
// only the wire.
func notDispatchedOf(err error) (plimsollv1.NotDispatchedReason, bool) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return 0, false
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		if nd, ok := v.(*plimsollv1.NotDispatched); ok {
			return nd.GetReason(), true
		}
	}
	return 0, false
}
