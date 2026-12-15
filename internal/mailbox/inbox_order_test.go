package mailbox

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/openclaw/turnwire/internal/guard"
)

func TestConcurrentInboxPaginationMatchesReplay(t *testing.T) {
	ctx := context.Background()
	allow := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}}
	sender := newEndpoint(t, "sender", nil, allow)
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, allow)
	sender.service.peers = map[string]string{"receiver": receiver.signer.PublicKey()}
	const count = 8
	receiver.service.semaphore = make(chan struct{}, count)
	var inputs []ReceiveInput
	for i := range count {
		out, err := sender.service.Send(ctx, SendInput{Destination: "receiver", Text: fmt.Sprintf("note %d", i)})
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, ReceiveInput{Envelope: *out.Envelope})
	}
	start, done := make(chan struct{}), make(chan error, count)
	for _, in := range inputs {
		go func() { <-start; _, err := receiver.service.Receive(ctx, in); done <- err }()
	}
	close(start)
	for range inputs {
		if err := <-done; err != nil {
			t.Errorf("receive: %v", err)
		}
	}
	if t.Failed() {
		return
	}
	var live []Message
	var cursor uint64
	for range count {
		page, err := receiver.service.Inbox(ctx, InboxInput{Limit: 1, AfterSequence: cursor})
		if err != nil || len(page.Messages) != 1 {
			t.Fatalf("live page after %d: %+v, %v", cursor, page.Messages, err)
		}
		live = append(live, page.Messages[0])
		cursor = page.Messages[0].AuditSequence
	}
	receiver = restartService(t, receiver)
	replayed, err := receiver.service.Inbox(ctx, InboxInput{Limit: count})
	if err != nil || !reflect.DeepEqual(live, replayed.Messages) {
		t.Fatalf("paginated inbox differs after replay: %v", err)
	}
}
