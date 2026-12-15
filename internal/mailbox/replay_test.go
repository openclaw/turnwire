package mailbox

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/guard"
	"github.com/openclaw/turnwire/internal/identity"
)

func restartOptions(endpoint endpointFixture) Options {
	old := endpoint.service
	return Options{
		Audit: endpoint.log, Signer: endpoint.signer, Peers: old.peers, Guard: old.guard,
		Approvals: endpoint.approvals, Policy: old.policy, PolicyVersion: old.policyVersion,
		DeploymentSHA256: old.deploymentSHA256, MaxMessageBytes: old.maxMessageBytes,
		Timeout: old.timeout, MaxMessageAge: old.maxMessageAge, MaxConcurrent: cap(old.semaphore),
		MaxRequestsPerMinute: maxRequestsPerMinute, MaxGuardCallsPerHour: maxGuardCallsPerHour,
		Now: old.now,
	}
}

func restartService(t *testing.T, endpoint endpointFixture) endpointFixture {
	t.Helper()
	if err := endpoint.service.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	service, err := New(restartOptions(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	endpoint.service = service
	return endpoint
}

func approvePending(t *testing.T, endpoint endpointFixture, messageID string) {
	t.Helper()
	pending, err := endpoint.approvals.Pending(messageID)
	if err != nil {
		t.Fatal(err)
	}
	if err := endpoint.approvals.Approve(pending.Binding(), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRestartPreservesCompleteTransferResults(t *testing.T) {
	for _, test := range []struct{ name, text, decision, reason string }{
		{"allowed", "Meeting at 10:30.", guard.DecisionAllow, "allowed"},
		{"model review", "Review this scheduling note.", guard.DecisionReview, "ambiguous"},
		{"deterministic review", "Card 4111 1111 1111 1111", guard.DecisionAllow, "allowed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			verdict := guard.Verdict{Decision: test.decision, ReasonCode: test.reason, DataClasses: []string{"coordination"}, Explanation: "Synthetic fixture."}
			work := newEndpoint(t, "work", map[string]string{}, &fakeGuard{verdict: verdict})
			personal := newEndpoint(t, "personal", map[string]string{"work": work.signer.PublicKey()}, &fakeGuard{verdict: verdict})
			work.service.peers["personal"] = personal.signer.PublicKey()
			input := SendInput{Destination: "personal", Text: test.text, RequestID: "restart-result"}
			sent, err := work.service.Send(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if sent.Status == "review_required" {
				approvePending(t, work, sent.MessageID)
				sent, err = work.service.Send(context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
			}
			if sent.Envelope == nil {
				t.Fatalf("send status = %s", sent.Status)
			}
			received, err := personal.service.Receive(context.Background(), ReceiveInput{Envelope: *sent.Envelope})
			if err != nil {
				t.Fatal(err)
			}
			if received.Status == "review_required" {
				approvePending(t, personal, sent.MessageID)
				received, err = personal.service.Receive(context.Background(), ReceiveInput{Envelope: *sent.Envelope})
				if err != nil {
					t.Fatal(err)
				}
			}
			work = restartService(t, work)
			personal = restartService(t, personal)
			retriedSend, err := work.service.Send(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(retriedSend, sent) {
				t.Errorf("send result changed after restart: reason %q -> %q", sent.ReasonCode, retriedSend.ReasonCode)
			}
			retriedReceive, err := personal.service.Receive(context.Background(), ReceiveInput{Envelope: *sent.Envelope})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(retriedReceive, received) {
				t.Errorf("receive result changed after restart: reason %q -> %q", received.ReasonCode, retriedReceive.ReasonCode)
			}
		})
	}
}

func TestLegacyReleaseRecoversDeterministicReviewReason(t *testing.T) {
	endpoint := newEndpoint(t, "work", map[string]string{"personal": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, &fakeGuard{})
	input := SendInput{Destination: "personal", Text: "Card 4111 1111 1111 1111", RequestID: "legacy-request", ConversationID: "legacy-conversation"}
	details := messageDetails("outbound", "work", "personal", "legacy-message")
	appendEvent := func(kind, text, code string, fields map[string]string) audit.Entry {
		t.Helper()
		entry, err := endpoint.service.appendEvent("legacy-message", input.RequestID, input.ConversationID, kind, "completed", code, text, fields)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	submitted := appendEvent(eventMessageSubmitted, input.Text, "", details)
	for _, evaluation := range []struct{ kind, decision, reason string }{
		{eventDeterministicGuard, "review", "payment_card"},
		{eventModelGuard, "allow", "allowed"},
	} {
		fields := messageDetails("outbound", "work", "personal", "legacy-message")
		fields["decision"], fields["reason_code"] = evaluation.decision, evaluation.reason
		appendEvent(evaluation.kind, "", "", fields)
	}
	approved := appendEvent(eventApprovalConsumed, "", "payment_card", details)
	envelope := Envelope{Version: 1, MessageID: "legacy-message", RequestID: input.RequestID, ConversationID: input.ConversationID,
		Source: "work", Destination: "personal", CreatedAt: submitted.Timestamp, Body: input.Text, BodySHA256: hashText(input.Text),
		PolicyVersion: "test-v1", GuardModel: "gpt-5.4-2026-03-05", GuardDecision: "review_approved", SourceAuditSequence: approved.Seq, SourceAuditHead: approved.EntryHash}
	if err := signEnvelope(endpoint.signer, &envelope); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	appendEvent(eventOutboundReleased, string(encoded), "", details)
	endpoint = restartService(t, endpoint)
	result, err := endpoint.service.Send(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if result.ReasonCode != "payment_card" {
		t.Fatalf("legacy reason = %q, want payment_card", result.ReasonCode)
	}
}

func TestReturnedMessagesAndReceiptsAreCallerOwned(t *testing.T) {
	ctx := context.Background()
	allow := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}}
	sender := newEndpoint(t, "sender", nil, allow)
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, allow)
	sender.service.peers = map[string]string{"receiver": receiver.signer.PublicKey()}
	input := SendInput{Destination: "receiver", RequestID: "owned", Text: "coordination"}
	sent, err := sender.service.Send(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	original := *sent.Envelope
	delivered, err := receiver.service.Receive(ctx, ReceiveInput{original})
	if err != nil {
		t.Fatal(err)
	}
	receipt := *delivered.Acknowledgement
	for i := 0; i < 4; i++ {
		sent.Envelope.Body = "changed by caller"
		delivered.Acknowledgement.Signature = "changed by caller"
		if i == 2 {
			sender = restartService(t, sender)
			receiver = restartService(t, receiver)
		}
		sent, err = sender.service.Send(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		delivered, err = receiver.service.Receive(ctx, ReceiveInput{original})
		if err != nil {
			t.Fatal(err)
		}
		if sent.Envelope == nil || *sent.Envelope != original {
			t.Fatalf("retry %d returned a changed envelope", i)
		}
		if delivered.Acknowledgement == nil || *delivered.Acknowledgement != receipt {
			t.Fatalf("retry %d returned a changed acknowledgement", i)
		}
	}
}

func TestRestartRejectsTransfersForAnotherEndpointName(t *testing.T) {
	allow := guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed", DataClasses: []string{"coordination"}, Explanation: "Synthetic note."}
	deny := guard.Verdict{Decision: guard.DecisionDeny, ReasonCode: "denied", DataClasses: []string{"coordination"}, Explanation: "Synthetic note."}
	sender := newEndpoint(t, "sender", map[string]string{}, &fakeGuard{verdict: allow})
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, &fakeGuard{verdict: deny})
	sender.service.peers["receiver"] = receiver.signer.PublicKey()
	ctx := context.Background()
	sent, err := sender.service.Send(ctx, SendInput{RequestID: "bound-request", Destination: "receiver", Text: "Meeting at noon."})
	if err != nil || sent.Envelope == nil {
		t.Fatalf("send: %v, %v", sent.Status, err)
	}
	// A denied inbound transfer binds the receiver without creating a local receipt.
	got, err := receiver.service.Receive(ctx, ReceiveInput{Envelope: *sent.Envelope})
	if err != nil || got.Status != "denied" {
		t.Fatalf("receive: %v, %v", got.Status, err)
	}
	for _, endpoint := range []endpointFixture{sender, receiver} {
		t.Run(endpoint.signer.Name(), func(t *testing.T) {
			if err := endpoint.service.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			renamed, err := identity.LoadOrCreate(filepath.Dir(endpoint.log.Path()), "renamed", false)
			if err != nil || renamed.PublicKey() != endpoint.signer.PublicKey() {
				t.Fatalf("load original key under changed name: %v", err)
			}
			opts := restartOptions(endpoint)
			opts.Signer = renamed
			service, err := New(opts)
			if err == nil {
				_ = service.Shutdown(ctx)
				t.Fatal("replayed another endpoint's message history")
			}
			if !strings.Contains(err.Error(), "endpoint name") {
				t.Fatalf("unexpected startup error: %v", err)
			}
			restartService(t, endpoint)
		})
	}
}

func TestDeniedReceiveCanBeRetriedAfterRestart(t *testing.T) {
	ctx := context.Background()
	allow := guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed", DataClasses: []string{"coordination"}, Explanation: "Synthetic note."}
	deny := guard.Verdict{Decision: guard.DecisionDeny, ReasonCode: "denied", DataClasses: []string{"coordination"}, Explanation: "Synthetic note."}
	sender := newEndpoint(t, "sender", nil, &fakeGuard{verdict: allow})
	inboundGuard := &fakeGuard{verdict: deny}
	receiver := newEndpoint(t, "receiver", map[string]string{"sender": sender.signer.PublicKey()}, inboundGuard)
	sender.service.peers = map[string]string{"receiver": receiver.signer.PublicKey()}
	sent, err := sender.service.Send(ctx, SendInput{RequestID: "retry", Destination: "receiver", Text: "Meeting at noon."})
	if err != nil || sent.Envelope == nil {
		t.Fatalf("send: %v, %v", sent.Status, err)
	}
	input := ReceiveInput{Envelope: *sent.Envelope}
	denied, err := receiver.service.Receive(ctx, input)
	if err != nil || denied.Status != "denied" || denied.Acknowledgement != nil {
		t.Fatalf("initial receive: %+v, %v", denied, err)
	}
	inbox, err := receiver.service.Inbox(ctx, InboxInput{})
	if err != nil || len(inbox.Messages) != 0 {
		t.Fatalf("inbox after denial: %+v, %v", inbox, err)
	}

	receiver = restartService(t, receiver)
	inboundGuard.mu.Lock()
	inboundGuard.verdict = allow
	inboundGuard.mu.Unlock()
	changed := input
	changed.Envelope.RequestID = "alternate"
	if err := signEnvelope(sender.signer, &changed.Envelope); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.service.Receive(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed signed envelope: %v", err)
	}
	if calls := inboundGuard.callCount(); calls != 1 {
		t.Fatalf("guard calls after conflict = %d, want 1", calls)
	}
	accepted, err := receiver.service.Receive(ctx, input)
	if err != nil || accepted.Status != "accepted" || accepted.Acknowledgement == nil {
		t.Fatalf("retried receive: %+v, %v", accepted, err)
	}
	receiver = restartService(t, receiver)
	cached, err := receiver.service.Receive(ctx, input)
	if err != nil || !reflect.DeepEqual(cached, accepted) || inboundGuard.callCount() != 2 {
		t.Fatalf("cached receive: %+v, %v, guard calls %d", cached, err, inboundGuard.callCount())
	}
	inbox, err = receiver.service.Inbox(ctx, InboxInput{})
	if err != nil || len(inbox.Messages) != 1 || inbox.Messages[0].MessageID != sent.MessageID {
		t.Fatalf("inbox after acceptance: %+v, %v", inbox, err)
	}
}
