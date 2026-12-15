package mailbox

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/guard"
)

func TestPendingReviewSurvivesALaterAllow(t *testing.T) {
	for _, direction := range []string{"outbound", "inbound"} {
		t.Run(direction, func(t *testing.T) {
			for _, restart := range []bool{false, true} {
				variant := "live"
				if restart {
					variant = "restarted"
				}
				t.Run(variant, func(t *testing.T) {
					allow := guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}
					review := guard.Verdict{Decision: guard.DecisionReview, ReasonCode: "ambiguous"}
					sg, rg := &fakeGuard{verdict: allow}, &fakeGuard{verdict: allow}
					a := newEndpoint(t, "a", nil, sg)
					b := newEndpoint(t, "b", map[string]string{"a": a.signer.PublicKey()}, rg)
					a.service.peers = map[string]string{"b": b.signer.PublicKey()}
					ctx := context.Background()
					proposal := SendInput{Destination: "b", Text: "status update", RequestID: "fixed"}
					if direction == "outbound" {
						sg.verdict = review
						first, err := a.service.Send(ctx, proposal)
						if err != nil || first.Status != "review_required" {
							t.Fatalf("initial review: %+v, %v", first, err)
						}
						if restart {
							a = restartService(t, a)
						}
						sg.verdict = allow
						retry, err := a.service.Send(ctx, proposal)
						if err != nil || retry.Status != "review_required" || retry.Envelope != nil {
							t.Fatalf("pending proposal escaped on changed verdict: %s, %v", retry.Status, err)
						}
						approvePending(t, a, first.MessageID)
						granted, err := a.service.Send(ctx, proposal)
						if err != nil || granted.Envelope == nil || granted.Envelope.GuardDecision != "review_approved" {
							t.Fatalf("approved proposal: %+v, %v", granted, err)
						}
						return
					}
					sent, err := a.service.Send(ctx, proposal)
					if err != nil {
						t.Fatal(err)
					}
					input := ReceiveInput{Envelope: *sent.Envelope}
					rg.verdict = review
					first, err := b.service.Receive(ctx, input)
					if err != nil || first.Status != "review_required" {
						t.Fatalf("initial review: %+v, %v", first, err)
					}
					if restart {
						b = restartService(t, b)
					}
					rg.verdict = allow
					retry, err := b.service.Receive(ctx, input)
					if err != nil || retry.Status != "review_required" || retry.Acknowledgement != nil {
						t.Fatalf("pending inbound message escaped on changed verdict: %s, %v", retry.Status, err)
					}
					approvePending(t, b, first.MessageID)
					granted, err := b.service.Receive(ctx, input)
					if err != nil || granted.Acknowledgement == nil || granted.Decision != "review_approved" {
						t.Fatalf("approved receipt: %+v, %v", granted, err)
					}
				})
			}
		})
	}
}

func TestAuditedReviewSurvivesFailureBeforePendingWrite(t *testing.T) {
	for _, restart := range []bool{false, true} {
		model := &fakeGuard{verdict: guard.Verdict{Decision: guard.DecisionReview, ReasonCode: "ambiguous"}}
		peer := newEndpoint(t, "sender", map[string]string{"receiver": strings.Repeat("A", 43)}, model)
		input := SendInput{RequestID: "retry", ConversationID: "thread", Destination: "receiver", Text: "status update"}
		broken, err := approval.Open(filepath.Dir(peer.log.Path()), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := broken.Close(); err != nil {
			t.Fatal(err)
		}
		peer.service.approvals = broken
		if _, err := peer.service.Send(context.Background(), input); err == nil {
			t.Fatal("first pending write succeeded with a closed store")
		}
		peer.service.approvals = peer.approvals
		if restart {
			peer = restartService(t, peer)
		}
		model.verdict = guard.Verdict{Decision: guard.DecisionAllow, ReasonCode: "allowed"}
		out, err := peer.service.Send(context.Background(), input)
		if err != nil || out.Status != "review_required" || out.Envelope != nil || out.ReasonCode != "ambiguous" {
			t.Fatalf("restart=%t: audited review lost: %s, %v", restart, out.Status, err)
		}
	}
}
