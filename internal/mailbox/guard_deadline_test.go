package mailbox

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/guard"
)

// delayedDeadline keeps an elapsed deadline observable while delivery of the
// parent's cancellation notification is pending.
type delayedDeadline struct {
	context.Context
	end time.Time
}

func (c delayedDeadline) Deadline() (time.Time, bool) { return c.end, true }

func TestGuardRefusesResultBeforeDeadlineNotification(t *testing.T) {
	evaluator := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}}
	peer := newEndpoint(t, "peer", nil, evaluator)
	ep := newEndpoint(t, "sender", map[string]string{"peer": peer.signer.PublicKey()}, evaluator)
	parent, notify := context.WithCancel(context.Background())
	defer notify()
	ctx := delayedDeadline{parent, time.Now().Add(-time.Millisecond)}
	out, err := ep.service.Send(ctx, SendInput{Destination: "peer", Text: "meeting at noon", RequestID: "deadline"})
	if !errors.Is(err, context.DeadlineExceeded) || out.Envelope != nil {
		t.Fatalf("guard result after deadline: err=%v, released=%t", err, out.Envelope != nil)
	}
	var last audit.Entry
	if err := ep.log.Scan(func(e audit.Entry) error { last = e; return nil }); err != nil {
		t.Fatal(err)
	}
	if last.Type != eventGuardFailed || last.ErrorCode != "timeout" {
		t.Fatalf("final event %q with code %q", last.Type, last.ErrorCode)
	}
}
