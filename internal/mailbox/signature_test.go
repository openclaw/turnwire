package mailbox

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/guard"
)

func TestReceiveRejectsSignatureAliasesBeforeBindingMessage(t *testing.T) {
	allow := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}}
	sender := newEndpoint(t, "sender", nil, allow)
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, allow)
	sender.service.peers = map[string]string{"receiver": receiver.signer.PublicKey()}
	ctx := context.Background()
	sent, err := sender.service.Send(ctx, SendInput{Destination: "receiver", Text: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	original := *sent.Envelope
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := len(original.Signature) - 1
	index := strings.IndexByte(alphabet, original.Signature[last])
	for _, alias := range []string{
		original.Signature + "\n",
		original.Signature[:last] + string(alphabet[index|1]),
	} {
		changed := original
		changed.Signature = alias
		if _, err := receiver.service.Receive(ctx, ReceiveInput{Envelope: changed}); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("receive signature alias: got %v, want unauthorized", err)
		}
	}
	received, err := receiver.service.Receive(ctx, ReceiveInput{Envelope: original})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.service.Confirm(ctx, ConfirmInput{Acknowledgement: *received.Acknowledgement}); err != nil {
		t.Fatal(err)
	}
}
