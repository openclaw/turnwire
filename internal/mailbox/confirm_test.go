package mailbox

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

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

func TestClockRollbackCannotJoinTwoDisjointFreshnessWindows(t *testing.T) {
	allow := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}}
	sender := newEndpoint(t, "sender", nil, allow)
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, allow)
	sender.service.peers = map[string]string{"receiver": receiver.signer.PublicKey()}
	ctx := context.Background()
	sent, err := sender.service.Send(ctx, SendInput{RequestID: "clock", ConversationID: "thread", Destination: "receiver", Text: "status update"})
	if err != nil {
		t.Fatal(err)
	}
	received, err := receiver.service.Receive(ctx, ReceiveInput{Envelope: *sent.Envelope})
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"receive", "confirm"} {
		t.Run(operation, func(t *testing.T) {
			service := receiver.service
			stamp := sent.Envelope.CreatedAt
			if operation == "confirm" {
				service = sender.service
				stamp = received.Acknowledgement.ReceivedAt
			}
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil {
				t.Fatal(err)
			}
			later := at.Add(service.maxMessageAge + time.Hour)
			earlier := at.Add(-time.Hour)
			// The budget and first freshness check see a stale message. After
			// rollback it is too far in the future. Neither instant admits it.
			samples := 0
			clock := service.now
			defer func() { service.now = clock }()
			service.now = func() time.Time {
				samples++
				if samples <= 2 {
					return later
				}
				return earlier
			}
			if operation == "receive" {
				_, err = service.Receive(ctx, ReceiveInput{Envelope: *sent.Envelope})
			} else {
				_, err = service.Confirm(ctx, ConfirmInput{Acknowledgement: *received.Acknowledgement})
			}
			if !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("admitted signed input outside both windows: %v", err)
			}
		})
	}
}

func TestMaximumMessageAgeBoundsSignedTransfers(t *testing.T) {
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
	for _, tc := range []struct {
		name    string
		service *Service
		stamp   string
		retry   func() error
	}{
		{"receive", receiver.service, sent.Envelope.CreatedAt, func() error {
			_, err := receiver.service.Receive(ctx, ReceiveInput{Envelope: *sent.Envelope})
			return err
		}},
		{"confirm", sender.service, received.Acknowledgement.ReceivedAt, func() error {
			_, err := sender.service.Confirm(ctx, ConfirmInput{Acknowledgement: *received.Acknowledgement})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stamp, err := time.Parse(time.RFC3339Nano, tc.stamp)
			if err != nil {
				t.Fatal(err)
			}
			tc.service.maxMessageAge = math.MaxInt64
			now := stamp.Add(tc.service.maxMessageAge)
			tc.service.now = func() time.Time { return now }
			if err := tc.retry(); err != nil {
				t.Fatalf("at the age limit: %v", err)
			}
			now = now.Add(time.Nanosecond)
			if err := tc.retry(); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("one nanosecond beyond the age limit: got %v, want ErrUnauthorized", err)
			}
		})
	}
}
