package mailbox

import (
	"context"
	"errors"
	"testing"

	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/guard"
)

func TestConcurrentConfirmReturnsOneAuditReceipt(t *testing.T) {
	allow := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}}
	sender := newEndpoint(t, "sender", nil, allow)
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, allow)
	sender.service.peers = map[string]string{"receiver": receiver.signer.PublicKey()}
	ctx := context.Background()
	sent, err := sender.service.Send(ctx, SendInput{Destination: "receiver", Text: "Meeting at noon."})
	if err != nil {
		t.Fatal(err)
	}
	received, err := receiver.service.Receive(ctx, ReceiveInput{Envelope: *sent.Envelope})
	if err != nil {
		t.Fatal(err)
	}
	input := ConfirmInput{Acknowledgement: *received.Acknowledgement}

	type result struct {
		out ConfirmOutput
		err error
	}
	const callers = 8
	results := make(chan result, callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			<-start
			out, err := sender.service.Confirm(ctx, input)
			results <- result{out, err}
		}()
	}
	close(start)
	var completed []ConfirmOutput
	for range callers {
		r := <-results
		if errors.Is(r.err, ErrBusy) {
			continue
		}
		if r.err != nil {
			t.Fatal(r.err)
		}
		completed = append(completed, r.out)
	}
	if len(completed) == 0 {
		t.Fatal("no confirmation succeeded")
	}

	sender = restartService(t, sender)
	replayed, err := sender.service.Confirm(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range completed {
		if out != replayed {
			t.Errorf("confirmation %+v changed after replay to %+v", out, replayed)
		}
	}
	entries := 0
	if err := sender.log.Scan(func(e audit.Entry) error {
		if e.Type == eventDeliveryConfirmed {
			entries++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if entries != 1 {
		t.Errorf("got %d confirmation records, want 1", entries)
	}
}
